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
        # The G9 test runner sets tempfile.tempdir to its controlled synthetic
        # root. Do not place fixture databases alongside the source checkout.
        self.temp = tempfile.TemporaryDirectory(prefix="core-admin-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "standalone.sqlite3"
        LocalAuthStore(self.path).initialize_schema()
        self.store = AdministrationStore(self.path)
        self.store.initialize_schema()
        self.actor = "synthetic-superadmin-id"

    def add_account(self, name="Example account"):
        return self.store.mutate(self.actor, "account_create", {"name": name})

    def add_active_member(self, account_id, email, role="member"):
        user_id = self.store.mutate(self.actor, "user_create", {
            "display_name": email.split("@", 1)[0], "email": email})
        self.store.mutate(self.actor, "membership_add", {
            "account_id": account_id, "user_id": user_id, "role": role})
        token = self.store.issue_activation(user_id, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Long-Passphrase-2030!"))
        return user_id

    def test_manager_can_delegate_only_current_effective_account_capabilities(self):
        account = self.add_account()
        manager = self.add_active_member(account, "manager@example.test", "manager")
        member = self.add_active_member(account, "member@example.test")
        foreign = self.add_active_member(self.add_account("Foreign account"),
                                         "foreign@example.test")
        self.store.grant_permission(self.actor, manager, account, "demo:read")

        self.assertTrue(self.store.delegate_permission(
            manager, member, account, "demo:read"))
        self.assertTrue(self.store.has_permission(member, account, "demo:read"))
        delegated = [row for row in self.store.snapshot()["grants"]
                     if row["user_id"] == member and row["capability"] == "demo:read"]
        self.assertEqual(len(delegated), 1)
        self.assertEqual(delegated[0]["granted_by"], manager)
        self.assertTrue(self.store.revoke_delegated_permission(
            manager, member, account, "demo:read"))
        self.assertFalse(self.store.has_permission(member, account, "demo:read"))

        with self.assertRaisesRegex(ValueError, "delegation_not_authorized"):
            self.store.delegate_permission(manager, member, account, "demo:manage")
        with self.assertRaisesRegex(ValueError, "membership_required"):
            self.store.delegate_permission(manager, foreign, account, "demo:read")
        with self.assertRaisesRegex(ValueError, "delegation_not_authorized"):
            self.store.delegate_permission(member, foreign, account, "demo:read")
        self.store.delegate_permission(manager, member, account, "demo:read")
        self.store.revoke_permission(self.actor, manager, account, "demo:read")
        self.assertFalse(self.store.has_permission(member, account, "demo:read"))
        events = [row["event"] for row in self.store.snapshot()["audit"]]
        self.assertIn("permission.delegated", events)
        self.assertIn("permission.delegation_revoked", events)

    def test_manager_delegation_rechecks_package_right_and_revocation(self):
        account = self.add_account()
        manager = self.add_active_member(account, "manager2@example.test", "manager")
        member = self.add_active_member(account, "member2@example.test")
        package = self.store.create_package(self.actor, "Read only", "",
                                            ["demo:other"])
        self.store.assign_package(self.actor, account, package)
        self.store.grant_permission(self.actor, manager, account, "demo:read")
        with self.assertRaisesRegex(ValueError, "delegation_not_authorized"):
            self.store.delegate_permission(manager, member, account, "demo:read")

        self.store.revoke_permission(self.actor, manager, account, "demo:read")
        with self.assertRaisesRegex(ValueError, "delegation_not_authorized"):
            self.store.delegate_permission(manager, member, account, "demo:read")

    def test_manager_cannot_revoke_another_actors_grant(self):
        account = self.add_account()
        manager = self.add_active_member(account, "manager3@example.test", "manager")
        member = self.add_active_member(account, "member3@example.test")
        self.store.grant_permission(self.actor, manager, account, "demo:read")
        self.store.grant_permission(self.actor, member, account, "demo:read")
        with self.assertRaisesRegex(ValueError, "delegated_permission_not_found"):
            self.store.revoke_delegated_permission(manager, member, account, "demo:read")
        self.assertTrue(self.store.has_permission(member, account, "demo:read"))

    def test_manager_role_revocation_disables_existing_delegation(self):
        account = self.add_account()
        manager = self.add_active_member(account, "demoted-manager@example.test", "manager")
        self.add_active_member(account, "remaining-manager@example.test", "manager")
        member = self.add_active_member(account, "demoted-member@example.test")
        self.store.grant_permission(self.actor, manager, account, "demo:read")
        self.store.delegate_permission(manager, member, account, "demo:read")
        self.assertTrue(self.store.has_permission(member, account, "demo:read"))
        self.store.mutate(self.actor, "membership_remove", {
            "user_id": manager, "account_id": account})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": manager, "account_id": account, "role": "member"})
        self.assertFalse(self.store.has_permission(member, account, "demo:read"))

    def test_manager_delegation_racing_source_revocation_fails_closed(self):
        account = self.add_account()
        manager = self.add_active_member(account, "racing-manager@example.test", "manager")
        member = self.add_active_member(account, "racing-member@example.test")
        self.store.grant_permission(self.actor, manager, account, "demo:read")
        barrier = Barrier(2)

        def delegate():
            barrier.wait(timeout=5)
            try:
                return self.store.delegate_permission(manager, member, account, "demo:read")
            except ValueError as exc:
                return str(exc)

        def revoke_source():
            barrier.wait(timeout=5)
            return self.store.revoke_permission(self.actor, manager, account, "demo:read")

        with ThreadPoolExecutor(max_workers=2) as pool:
            grant_future = pool.submit(delegate)
            revoke_future = pool.submit(revoke_source)
            grant_future.result(timeout=10)
            self.assertTrue(revoke_future.result(timeout=10))
        self.assertFalse(self.store.has_permission(manager, account, "demo:read"))
        self.assertFalse(self.store.has_permission(member, account, "demo:read"))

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

    def test_last_active_account_manager_cannot_be_removed_or_disabled_concurrently(self):
        account = self.add_account("Manager invariant account")
        first = self.add_active_member(account, "first-manager@example.test", "manager")
        pending = self.store.mutate(self.actor, "user_create", {
            "display_name": "Pending manager", "email": "pending-manager@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "account_id": account, "user_id": pending, "role": "manager"})
        before = self.store.snapshot()
        with self.assertRaisesRegex(ValueError, "last_account_manager_required"):
            self.store.mutate(self.actor, "membership_remove", {
                "account_id": account, "user_id": first})
        with self.assertRaisesRegex(ValueError, "last_account_manager_required"):
            self.store.mutate(self.actor, "user_disable", {"id": first})
        self.assertEqual(self.store.snapshot()["memberships"], before["memberships"])
        self.assertEqual(self.store.snapshot()["audit"], before["audit"])

        second = self.add_active_member(account, "second-manager@example.test", "manager")
        barrier = Barrier(2)

        def remove_manager(user_id):
            barrier.wait(timeout=5)
            try:
                self.store.mutate(self.actor, "membership_remove", {
                    "account_id": account, "user_id": user_id})
                return "removed"
            except ValueError as exc:
                return str(exc)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(remove_manager, (first, second)))
        self.assertCountEqual(results, ["removed", "last_account_manager_required"])
        final_snapshot = self.store.snapshot()
        active_user_ids = {row["id"] for row in final_snapshot["users"]
                           if row["status"] == "active"}
        remaining = [row for row in final_snapshot["memberships"]
                     if row["account_id"] == account and row["role"] == "manager"
                     and row["user_id"] in active_user_ids]
        self.assertEqual(len(remaining), 1)
        remaining_id = remaining[0]["user_id"]
        with self.assertRaisesRegex(ValueError, "last_account_manager_required"):
            self.store.mutate(self.actor, "user_disable", {"id": remaining_id})

        third = self.add_active_member(account, "third-manager@example.test", "manager")
        self.store.mutate(self.actor, "user_disable", {"id": remaining_id})
        self.assertTrue(any(row["id"] == third and row["status"] == "active"
                            for row in self.store.snapshot()["users"]))

    def test_account_setup_blocks_clients_until_active_manager_is_activated(self):
        account = self.add_account("Setup gate account")
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Initial manager", "email": "initial-manager@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "account_id": account, "user_id": user, "role": "manager"})
        self.assertEqual(self.store.snapshot()["accounts"][0]["administration_state"], "setup")
        self.assertEqual(self.store.client_contexts(user), [])
        self.assertIsNone(self.store.account_membership_role(user, account))
        with self.assertRaisesRegex(ValueError, "membership_required"):
            self.store.grant_permission(self.actor, user, account, "demo:read")

        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Initial-Manager-Passphrase-2030!"))
        self.assertEqual(self.store.snapshot()["accounts"][0]["administration_state"], "active")
        self.assertEqual(self.store.client_contexts(user)[0]["account_id"], account)
        self.assertEqual(self.store.account_membership_role(user, account), "manager")

    def test_account_can_be_created_atomically_with_active_manager(self):
        existing = self.add_account("Manager identity account")
        manager = self.add_active_member(existing, "cross-account-manager@example.test", "manager")
        before = self.store.snapshot()
        with self.assertRaisesRegex(ValueError, "account_manager_invalid"):
            self.store.mutate(self.actor, "account_create_managed", {
                "name": "Must roll back", "manager_user_id": "missing-user"})
        after = self.store.snapshot()
        self.assertEqual(before["accounts"], after["accounts"])
        self.assertEqual(before["audit"], after["audit"])
        account = self.store.mutate(self.actor, "account_create_managed", {
            "name": "Managed account", "manager_user_id": manager})
        state = next(row["administration_state"] for row in self.store.snapshot()["accounts"]
                     if row["id"] == account)
        self.assertEqual(state, "active")
        self.assertEqual(self.store.account_membership_role(manager, account), "manager")
        self.assertIn(account, {row["account_id"] for row in self.store.client_contexts(manager)})
        audit = [row["event"] for row in self.store.snapshot()["audit"]]
        self.assertIn("account.admin_ready", audit)

    def test_last_manager_guard_is_transactional_when_account_active(self):
        account = self.add_account("Transactional manager guard")
        manager = self.add_active_member(account, "transaction-guard@example.test", "manager")
        before = self.store.snapshot()
        with self.assertRaisesRegex(ValueError, "last_account_manager_required"):
            self.store.mutate(self.actor, "membership_remove", {
                "account_id": account, "user_id": manager})
        after = self.store.snapshot()
        self.assertEqual(before["memberships"], after["memberships"])
        self.assertEqual(before["audit"], after["audit"])

    def test_membership_role_change_is_audited_and_preserves_manager_invariant(self):
        account = self.add_account("Role change account")
        first = self.add_active_member(account, "role-first@example.test", "manager")
        second = self.add_active_member(account, "role-second@example.test")
        self.store.mutate(self.actor, "membership_role_update", {
            "account_id": account, "user_id": second, "role": "manager"})
        roles = {row["user_id"]: row["role"] for row in self.store.snapshot()["memberships"]
                 if row["account_id"] == account}
        self.assertEqual(roles[second], "manager")
        self.assertTrue(any(row["event"] == "membership.role_changed"
                            for row in self.store.snapshot()["audit"]))

        self.store.mutate(self.actor, "membership_role_update", {
            "account_id": account, "user_id": first, "role": "member"})
        before = self.store.snapshot()
        with self.assertRaisesRegex(ValueError, "last_account_manager_required"):
            self.store.mutate(self.actor, "membership_role_update", {
                "account_id": account, "user_id": second, "role": "member"})
        after = self.store.snapshot()
        self.assertEqual(before["memberships"], after["memberships"])
        self.assertEqual(before["audit"], after["audit"])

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
            db.execute("INSERT INTO core_client_credentials VALUES(?,?,?,?)",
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
        self.assertIn(b"Gestor inicial (opcional)", accounts_page.data)
        self.assertIn(b"recupera\xc3\xa7\xc3\xa3o", accounts_page.data)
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
        self.assertEqual(saved.headers["Location"],
                         "/dashboard/admin/core?success=account_created")
        refreshed = client.get("/dashboard/admin/core/accounts")
        self.assertEqual(refreshed.status_code, 200)
        self.assertIn(b"Synthetic account route check", refreshed.data)
        store = AdministrationStore(root / "standalone.sqlite3")
        self.assertEqual(len(store.snapshot()["accounts"]), 1)
        self.assertEqual(store.snapshot()["accounts"][0]["administration_state"], "setup")
        manager = store.mutate(self.actor, "user_create", {
            "display_name": "Route manager", "email": "route-manager@example.test"})
        store.mutate(self.actor, "membership_add", {
            "account_id": store.snapshot()["accounts"][0]["id"],
            "user_id": manager, "role": "member"})
        activation = store.issue_activation(manager, self.actor)
        self.assertTrue(store.activate_client(activation, "Synthetic-Route-Manager-Passphrase-2030!"))
        managed = client.post("/dashboard/admin/core", data={
            "csrf": token, "action": "account_create", "name": "Managed route account",
            "manager_user_id": manager})
        self.assertEqual(managed.status_code, 303)
        self.assertIn("success=account_created_managed", managed.headers["Location"])
        managed_account = next(row for row in store.snapshot()["accounts"]
                               if row["name"] == "Managed route account")
        self.assertEqual(managed_account["administration_state"], "active")
        new_member = store.mutate(self.actor, "user_create", {
            "display_name": "Role route member", "email": "role-route@example.test"})
        store.mutate(self.actor, "membership_add", {
            "account_id": managed_account["id"], "user_id": new_member, "role": "member"})
        role_activation = store.issue_activation(new_member, self.actor)
        self.assertTrue(store.activate_client(
            role_activation, "Synthetic-Role-Route-Passphrase-2030!"))
        role_change = client.post("/dashboard/admin/core", data={
            "csrf": token, "action": "membership_role_update",
            "account_id": managed_account["id"], "user_id": new_member, "role": "manager"})
        self.assertEqual(role_change.status_code, 303)
        self.assertIn("success=membership_role_updated", role_change.headers["Location"])
        self.assertEqual(store.account_membership_role(new_member, managed_account["id"]), "manager")
        invalid = client.post("/dashboard/admin/core", data={
            "csrf": token, "action": "account_create", "name": ""})
        self.assertEqual(invalid.status_code, 303)
        self.assertIn("error=invalid_input", invalid.headers["Location"])
        error_page = client.get(invalid.headers["Location"])
        self.assertEqual(error_page.status_code, 200)
        self.assertIn(b'class="error"', error_page.data)
        self.assertNotIn(b"Method Not Allowed", error_page.data)

    def test_versioned_accounts_api_reuses_admin_authorization_and_allowlists_fields(self):
        root = Path(self.temp.name) / "api-instance"
        initialize_standalone_instance(root)
        auth = LocalAuthStore(root / "standalone.sqlite3",
                              rate_limit_key=b"synthetic-api-test-rate-limit-key-32")
        auth.bootstrap_admin("api-admin@example.test", "Synthetic-Long-API-Passphrase-2030!")
        app = create_standalone_app(root)
        client = app.test_client()
        anonymous = client.get("/api/v1/core/accounts")
        self.assertEqual(anonymous.status_code, 401)
        self.assertEqual(anonymous.get_json(), {
            "error": {"code": "authentication_required"}})
        self.assertEqual(anonymous.headers["Cache-Control"], "no-store")
        client.get("/dashboard/login")
        with client.session_transaction() as session:
            csrf = session["csrf"]
        login = client.post("/dashboard/login", data={
            "username": "api-admin@example.test",
            "password": "Synthetic-Long-API-Passphrase-2030!", "csrf": csrf})
        self.assertEqual(login.status_code, 303)
        store = AdministrationStore(root / "standalone.sqlite3")
        account_id = store.mutate("synthetic-api-admin", "account_create", {
            "name": "API synthetic account"})
        response = client.get("/api/v1/core/accounts?limit=1&offset=0")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        body = response.get_json()["data"]
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["items"][0]["id"], account_id)
        self.assertEqual(set(body["items"][0]), {
            "id", "name", "status", "created_at", "updated_at", "administration_state"})
        detail = client.get(f"/api/v1/core/accounts/{account_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.get_json()["data"], body["items"][0])
        missing = client.get("/api/v1/core/accounts/not-an-account")
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.get_json(), {"error": {"code": "not_found"}})
        invalid_id = client.get("/api/v1/core/accounts/" + ("x" * 161))
        self.assertEqual(invalid_id.status_code, 400)
        self.assertEqual(client.get("/api/v1/core/accounts?limit=1000").status_code, 400)
        self.assertEqual(client.get("/api/v1/core/accounts?email=x").status_code, 400)
        self.assertEqual(client.get("/api/v1/core/accounts?limit=1&limit=2").status_code, 400)
        self.assertEqual(client.get("/api/v1/core/accounts?offset=+1").status_code, 400)
        client_user = store.mutate("synthetic-api-admin", "user_create", {
            "display_name": "API client", "email": "api-client@example.test"})
        store.mutate("synthetic-api-admin", "membership_add", {
            "account_id": account_id, "user_id": client_user, "role": "manager"})
        activation = store.issue_activation(client_user, "synthetic-api-admin")
        self.assertTrue(store.activate_client(
            activation, "Synthetic-Long-API-Client-Passphrase-2030!"))
        customer = app.test_client()
        customer.get("/dashboard/client/login")
        with customer.session_transaction() as session:
            csrf = session["csrf"]
        customer_login = customer.post("/dashboard/client/login", data={
            "email": "api-client@example.test",
            "password": "Synthetic-Long-API-Client-Passphrase-2030!", "csrf": csrf})
        self.assertEqual(customer_login.status_code, 303)
        denied = customer.get("/api/v1/core/accounts")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.get_json(), {"error": {"code": "forbidden"}})
        denied_detail = customer.get(f"/api/v1/core/accounts/{account_id}")
        self.assertEqual(denied_detail.status_code, 403)


if __name__ == "__main__":
    unittest.main()
