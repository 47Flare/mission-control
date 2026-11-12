from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore


RATE_KEY = b"synthetic-identity-rate-limit-key-32-bytes"
PASSWORD = "Synthetic-Identity-Passphrase-2031!"
CLIENT_PASSWORD = "Synthetic-Client-Passphrase-2031!"


class StandaloneIdentityEvolutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="atlas-identity-")
        self.db = Path(self.temp.name) / "standalone.sqlite3"
        self.auth = LocalAuthStore(self.db, rate_limit_key=RATE_KEY)
        self.auth.initialize_schema()
        self.store = AdministrationStore(self.db)
        self.store.initialize_schema()
        self.admin_id = self.auth.bootstrap_admin("owner@example.test", PASSWORD)
        self.store.synchronize_local_admins()

    def tearDown(self):
        self.temp.cleanup()

    def client_user(self, email="client@example.test"):
        account = self.store.mutate(self.admin_id, "account_create", {"name": "Synthetic account"})
        user = self.store.mutate(self.admin_id, "user_create", {
            "display_name": "Synthetic client", "email": email})
        self.store.mutate(self.admin_id, "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        token = self.store.issue_activation(user, self.admin_id)
        self.assertTrue(self.store.activate_client(token, CLIENT_PASSWORD))
        return user, account

    def test_superadmin_email_change_preserves_id_and_password(self):
        before = self.auth._find_admin("owner@example.test")
        original_hash = before["password_hash"]
        self.store.set_superadmin_email(self.admin_id, "gilbertoupt@gmail.com",
                                        expected_login="owner@example.test")
        self.assertIsNone(self.auth.verify_login("owner@example.test", PASSWORD, "127.0.0.1"))
        identity = self.auth.verify_login("gilbertoupt@gmail.com", PASSWORD, "127.0.0.1")
        self.assertEqual(identity.subject_id, self.admin_id)
        after = self.auth._find_admin("gilbertoupt@gmail.com")
        self.assertEqual(after["admin_id"], self.admin_id)
        self.assertEqual(after["password_hash"], original_hash)
        db = sqlite3.connect(self.db)
        try:
            row = db.execute("SELECT id,username,email FROM core_users WHERE id=?",
                             (self.admin_id,)).fetchone()
        finally:
            db.close()
        self.assertEqual(row, (self.admin_id, "gilbertoupt@gmail.com", "gilbertoupt@gmail.com"))

    def test_promote_and_revoke_existing_user_preserves_identity_and_membership(self):
        user, account = self.client_user()
        self.store.promote_superadmin(self.admin_id, user)
        promoted = self.auth.verify_login("client@example.test", CLIENT_PASSWORD, "127.0.0.1")
        self.assertEqual(promoted.subject_id, user)
        self.assertEqual(promoted.role, "superadmin")
        self.store.revoke_superadmin(self.admin_id, user)
        self.assertIsNone(self.auth.verify_login("client@example.test", CLIENT_PASSWORD, "127.0.0.1"))
        credentials = self.store.authenticate_client("client@example.test", CLIENT_PASSWORD,
            auth_store=self.auth, remote_addr="127.0.0.1")
        self.assertEqual(credentials[0], user)
        self.assertEqual(self.store.client_contexts(user)[0]["account_id"], account)
        self.store.promote_superadmin(self.admin_id, user)
        self.assertEqual(self.auth.verify_login("client@example.test", CLIENT_PASSWORD,
                                                "127.0.0.1").subject_id, user)

    def test_invite_is_one_use_and_revocation_disables_invited_admin(self):
        invitee, token = self.store.issue_superadmin_invite(
            self.admin_id, "invited@example.test", "Invited admin")
        self.assertTrue(self.store.activate_superadmin_invite(token, CLIENT_PASSWORD))
        self.assertFalse(self.store.activate_superadmin_invite(token, CLIENT_PASSWORD))
        identity = self.auth.verify_login("invited@example.test", CLIENT_PASSWORD, "127.0.0.1")
        self.assertEqual(identity.subject_id, invitee)
        self.store.revoke_superadmin(self.admin_id, invitee)
        self.assertIsNone(self.auth.verify_login("invited@example.test", CLIENT_PASSWORD, "127.0.0.1"))

    def test_pending_invite_can_be_revoked_before_activation(self):
        invitee, token = self.store.issue_superadmin_invite(
            self.admin_id, "pending@example.test", "Pending admin")
        self.store.revoke_superadmin_invite(self.admin_id, invitee)
        self.assertFalse(self.store.activate_superadmin_invite(token, CLIENT_PASSWORD))
        with self.assertRaisesRegex(ValueError, "superadmin_invite_not_active"):
            self.store.revoke_superadmin_invite(self.admin_id, invitee)

    def test_last_superadmin_and_self_revocation_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "last_superadmin_required"):
            self.store.revoke_superadmin("someone-else", self.admin_id)
        other, token = self.store.issue_superadmin_invite(self.admin_id, "other@example.test", "Other")
        self.store.activate_superadmin_invite(token, CLIENT_PASSWORD)
        with self.assertRaisesRegex(ValueError, "self_revocation_forbidden"):
            self.store.revoke_superadmin(self.admin_id, self.admin_id)
        self.store.revoke_superadmin(self.admin_id, other)
        with self.assertRaisesRegex(ValueError, "last_superadmin_required"):
            self.store.revoke_superadmin("second-active-superadmin", self.admin_id)

    def test_email_normalization_does_not_fold_provider_aliases(self):
        self.store.mutate(self.admin_id, "user_create", {
            "display_name": "One", "email": "first.last+tag@example.test"})
        self.store.mutate(self.admin_id, "user_create", {
            "display_name": "Two", "email": "firstlast@example.test"})
        with self.assertRaisesRegex(ValueError, "email_invalid"):
            self.store.mutate(self.admin_id, "user_create", {
                "display_name": "Bad", "email": "not-an-email"})

    def test_google_link_requires_authenticated_users_exact_verified_email_and_resolves_by_sub(self):
        self.store.set_superadmin_email(self.admin_id, "owner@example.test",
                                        expected_login="owner@example.test")
        with self.assertRaisesRegex(ValueError, "google_email_must_match_authenticated_user"):
            self.store.link_google_identity(self.admin_id, "google-sub-1", "other@example.test")
        self.assertTrue(self.store.link_google_identity(
            self.admin_id, "google-sub-1", "owner@example.test"))
        self.assertEqual(self.store.resolve_google_subject("google-sub-1"), {
            "user_id": self.admin_id, "role": "superadmin"})
        # A matching email claim without an already linked sub never resolves a user.
        self.assertIsNone(self.store.resolve_google_subject("unlinked-google-sub"))


if __name__ == "__main__":
    unittest.main()
