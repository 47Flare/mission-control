"""G50 contracts for Core account selection over the synthetic clients authority."""
import os
import unittest

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class LegacyAccountSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        self.f = self.fixture
        self.f.prepare()
        import clients
        from core.legacy_modules.account_selection import LegacyAccountSelection
        self.clients = clients
        self.selection = LegacyAccountSelection()
        self.user_id = self.f.user_for_client(self.f.CA)

    def as_user(self, client_id):
        from flask import session
        with self.clients.connect() as db:
            account = db.execute(
                "SELECT google_sub,session_version FROM clients WHERE id=?",
                (client_id,)).fetchone()
            identity = db.execute(
                "SELECT user_id,id FROM user_identities "
                "WHERE provider='google' AND subject=?", (account["google_sub"],)
            ).fetchone()
        session.update({
            "user_id": identity["user_id"], "identity_id": identity["id"],
            "client_id": client_id, "context_client_id": client_id,
            "access_client_id": client_id,
            "client_version": account["session_version"], "csrf": "synthetic-csrf",
        })

    def test_contexts_and_current_context_use_live_clients_authority(self):
        from flask import session
        with self.f.app.test_request_context("/"):
            self.as_user(self.f.CA)
            contexts = self.selection.contexts()
            self.assertEqual(len(contexts), 1)
            self.assertEqual(contexts[0]["context_client_id"], self.f.CA)
            self.assertEqual(contexts[0]["access_client_id"], self.f.CA)
            self.assertFalse(contexts[0]["delegated"])
            self.assertEqual(self.selection.current_context(), contexts[0])

            with self.clients.connect() as db:
                db.execute(
                    "UPDATE user_client_memberships SET active=0 "
                    "WHERE user_id=? AND client_id=?", (self.user_id, self.f.CA))
            self.assertIsNone(self.selection.current_context())
            self.assertNotIn("context_client_id", session)

    def test_browser_ids_are_selectors_and_cannot_spoof_another_account(self):
        from flask import abort
        from werkzeug.exceptions import HTTPException
        with self.f.app.test_request_context("/"):
            self.as_user(self.f.CA)
            # There is intentionally no user-id argument in the port contract.
            with self.assertRaises(TypeError):
                self.selection.select(self.user_id, self.f.CA, self.f.CA)
            with self.assertRaises(HTTPException) as denied:
                self.selection.select(self.f.CB, self.f.CB)
            self.assertEqual(denied.exception.code, 403)
            self.assertEqual(self.selection.current_context()["context_client_id"], self.f.CA)

    def test_membership_revocation_and_inactive_account_block_selection(self):
        from werkzeug.exceptions import HTTPException
        with self.f.app.test_request_context("/"):
            self.as_user(self.f.CA)
            with self.clients.connect() as db:
                db.execute("UPDATE user_client_memberships SET active=0 "
                           "WHERE user_id=? AND client_id=?", (self.user_id, self.f.CA))
            with self.assertRaises(HTTPException):
                self.selection.select(self.f.CA, self.f.CA)

        self.f.prepare()
        self.user_id = self.f.user_for_client(self.f.CA)
        with self.f.app.test_request_context("/"):
            self.as_user(self.f.CA)
            with self.clients.connect() as db:
                db.execute("UPDATE clients SET active=0 WHERE id=?", (self.f.CA,))
            with self.assertRaises(HTTPException):
                self.selection.select(self.f.CA, self.f.CA)

    def test_delegated_context_is_explicit_and_revoke_takes_effect_immediately(self):
        from flask import session
        self.f.set_client_permission(self.f.CA, "php", True, False, self.user_id)
        with self.f.app.app_context(), self.clients.connect() as db:
            db.execute(
                "INSERT INTO client_delegations "
                "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                "granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?, 'php',1,0,?,?,?,?)",
                (self.f.CB, self.f.CA, self.f.NOW, "fixture", self.f.NOW, "fixture"))
        with self.f.app.test_request_context("/"):
            self.as_user(self.f.CA)
            delegated = next(item for item in self.selection.contexts()
                             if item["context_client_id"] == self.f.CB
                             and item["access_client_id"] == self.f.CA)
            self.assertTrue(delegated["delegated"])
            self.assertEqual(
                self.selection.select(self.f.CB, self.f.CA), delegated)
            self.assertEqual(self.selection.current_context(), delegated)

            with self.clients.connect() as db:
                db.execute(
                    "UPDATE client_delegations SET can_view=0 "
                    "WHERE owner_client_id=? AND delegate_client_id=? AND module='php'",
                    (self.f.CB, self.f.CA))
            self.assertIsNone(self.selection.current_context())
            self.assertNotIn("context_client_id", session)


if __name__ == "__main__":
    unittest.main(verbosity=2)
