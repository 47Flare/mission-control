"""Synthetic checks for host-owned Dashboard preference scope and updates."""
import os
import unittest
from pathlib import Path

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


class DashboardPreferencesPortTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def setUp(self):
        from core.dashboard_lab import create_modular_dashboard_lab_app
        from core.legacy_modules.dashboard_preferences import LegacyDashboardPreferences
        from core.legacy_modules.dashboard_read_model import LegacyDashboardReadModel
        from test_g53_client_home_dashboard_lab import _SyntheticCoreOAuthFlow

        self.f = self.fixture
        self.f.prepare()
        with self.f.app.app_context(), self.f.clients.connect() as db:
            db.execute("DELETE FROM dashboard_pins")
            db.execute("DELETE FROM dashboard_pin_preferences")
        self.model = LegacyDashboardReadModel()
        self.preferences = LegacyDashboardPreferences()
        self.app = create_modular_dashboard_lab_app(
            secret_key="synthetic-g55-dashboard-preferences-key-32-bytes",
            clients_db=self.f.app.config["CLIENTS_DB"],
            template_folder=str((Path(self.f.app.root_path) /
                                 self.f.app.template_folder).resolve()),
            enabled_plugins=set(), enable_synthetic_auth=True,
            synthetic_auth_fixtures={
                "client": "subject-a", "client-b": "subject-b",
                "admin": "synthetic-admin"},
            core_only_auth=True,
            synthetic_oauth_flow_factory=lambda **services:
                _SyntheticCoreOAuthFlow(**services))
        self.app.config["TESTING"] = True

        # Synthetic mounted destinations let the read model supply the exact
        # current catalogue that the preferences adapter must honor.
        for path, endpoint in (
                ("/dashboard/client/hosting", "g55_client_hosting"),
                ("/dashboard/client/php", "g55_client_php"),
                ("/dashboard/hosting", "g55_admin_hosting"),
                ("/dashboard/email", "g55_admin_email")):
            self.app.add_url_rule(path, endpoint, lambda: "fixture", methods=["GET"])

        @self.app.route("/__test/preferences", methods=["GET", "POST"])
        def preferences_probe():
            from dataclasses import replace
            from flask import abort, jsonify, request

            manager = self.app.extensions["47flare.plugin_manager"]
            identity = manager.services.identity.current_identity()
            visible = self.model.read(identity).tools
            if request.args.get("mismatch") == "1":
                identity = replace(identity, subject_id="other-subject")
            try:
                if request.method == "POST":
                    snapshot = self.preferences.update(
                        identity, request.form.get("path", ""),
                        request.form.get("action", ""), visible)
                else:
                    snapshot = self.preferences.read(identity, visible)
            except PermissionError:
                abort(403)
            except RuntimeError:
                abort(503)
            return jsonify({
                "enabled": snapshot.enabled,
                "pinned_paths": list(snapshot.pinned_paths),
                "visible_paths": [tool["path"] for tool in visible],
            })

        self.http = self.app.test_client()

    def _login(self, role):
        if role == "client-b":
            self.app.extensions["47flare.identity.oauth_flow"].fixtures["client"] = "subject-b"
        path = ("/dashboard/login/google?as=client" if role.startswith("client")
                else "/dashboard/login/google")
        start = self.http.get(path)
        self.assertEqual(start.status_code, 302)
        callback = self.http.get(start.headers["Location"])
        self.assertEqual(callback.status_code, 303)

    def _select_context(self, context_id, access_id):
        with self.http.session_transaction() as session:
            csrf = session["csrf"]
        response = self.http.post("/dashboard/select-account", data={
            "csrf": csrf, "context_client_id": context_id,
            "access_client_id": access_id,
        })
        self.assertEqual(response.status_code, 303)

    def test_direct_client_defaults_empty_state_and_visible_path_guard(self):
        self.f.set_client_permission(self.f.CA, "hosting", True, False,
                                     self.f.user_for_client(self.f.CA))
        self._login("client")

        initial = self.http.get("/__test/preferences").json
        self.assertTrue(initial["enabled"])
        self.assertIn("/dashboard/client/hosting", initial["visible_paths"])
        self.assertEqual(initial["pinned_paths"], initial["visible_paths"][:4])
        for path in initial["visible_paths"]:
            unpinned = self.http.post("/__test/preferences", data={
                "path": path, "action": "unpin"})
            self.assertEqual(unpinned.status_code, 200)
        self.assertEqual(unpinned.json["pinned_paths"], [])
        self.assertEqual(self.http.get("/__test/preferences").json["pinned_paths"], [])

        forged = self.http.post("/__test/preferences", data={
            "path": "/dashboard/clients", "action": "pin"})
        self.assertEqual(forged.status_code, 403)
        mismatch = self.http.get("/__test/preferences?mismatch=1")
        self.assertEqual(mismatch.status_code, 403)
        mismatch_update = self.http.post(
            "/__test/preferences?mismatch=1", data={
                "path": "/dashboard/client/hosting", "action": "pin"})
        self.assertEqual(mismatch_update.status_code, 403)

    def test_store_can_be_replaced_at_adapter_construction(self):
        from core.legacy_modules.dashboard_preferences import LegacyDashboardPreferences
        from core.legacy_modules.dashboard_preferences_store import (
            SQLiteDashboardPreferencesStore)

        replacement = SQLiteDashboardPreferencesStore(self.f.clients.connect)
        adapter = LegacyDashboardPreferences(store=replacement)
        self.assertIs(adapter.store, replacement)

    def test_delegated_context_has_separate_scope_and_revocation_hides_pin(self):
        delegate_user = self.f.user_for_client(self.f.CB)
        self.f.set_client_permission(self.f.CB, "php", True, False, delegate_user)
        with self.f.app.app_context(), self.f.clients.connect() as db:
            db.execute(
                "INSERT INTO client_delegations "
                "(owner_client_id,delegate_client_id,module,can_view,can_manage,"
                "granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?,'php',1,0,?,?,?,?)",
                (self.f.CA, self.f.CB, self.f.NOW, "fixture", self.f.NOW, "fixture"))
        self._login("client-b")

        # Authenticated users with multiple accounts may have no selected
        # context yet: reads are empty, but writes cannot create a scope.
        unselected = self.http.get("/__test/preferences").json
        self.assertTrue(unselected["enabled"])
        self.assertEqual(unselected["pinned_paths"], [])
        blocked = self.http.post("/__test/preferences", data={
            "path": "/dashboard/client/php", "action": "pin"})
        self.assertEqual(blocked.status_code, 403)
        with self.f.app.app_context(), self.f.clients.connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM dashboard_pin_preferences").fetchone()[0], 0)

        self._select_context(self.f.CA, self.f.CB)

        visible = self.http.get("/__test/preferences").json
        self.assertIn("/dashboard/client/php", visible["visible_paths"])
        self.assertEqual(visible["pinned_paths"], ["/dashboard/client/php"])
        response = self.http.post("/__test/preferences", data={
            "path": "/dashboard/client/php", "action": "unpin"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["pinned_paths"], [])

        # Switching to the delegate's direct account uses a distinct context
        # key, so the PHP default remains pinned there.
        self._select_context(self.f.CB, self.f.CB)
        direct = self.http.get("/__test/preferences").json
        self.assertEqual(direct["pinned_paths"], direct["visible_paths"][:4])
        self.assertIn("/dashboard/client/php", direct["pinned_paths"])

        with self.f.app.app_context(), self.f.clients.connect() as db:
            stored = db.execute(
                "SELECT principal,context_id,access_id FROM dashboard_pin_preferences").fetchall()
        self.assertEqual(len(stored), 1)
        self.assertEqual((stored[0][1], stored[0][2]), (self.f.CA, self.f.CB))

        self._select_context(self.f.CA, self.f.CB)
        with self.f.app.app_context(), self.f.clients.connect() as db:
            db.execute("DELETE FROM client_delegations WHERE owner_client_id=? "
                       "AND delegate_client_id=? AND module='php'",
                       (self.f.CA, self.f.CB))
        revoked = self.http.get("/__test/preferences")
        self.assertEqual(revoked.status_code, 200)
        self.assertTrue(revoked.json["enabled"])
        self.assertEqual(revoked.json["pinned_paths"], [])
        revoked_update = self.http.post("/__test/preferences", data={
            "path": "/dashboard/client/php", "action": "pin"})
        self.assertEqual(revoked_update.status_code, 403)

    def test_admin_scope_is_separate_and_missing_storage_disables_reads(self):
        from unittest.mock import patch

        self._login("admin")
        admin = self.http.get("/__test/preferences").json
        self.assertIn("/dashboard/email", admin["visible_paths"])
        pinned = self.http.post("/__test/preferences", data={
            "path": "/dashboard/email", "action": "pin"})
        self.assertEqual(pinned.status_code, 200)
        self.assertIn("/dashboard/email", pinned.json["pinned_paths"])

        with patch.object(self.preferences.store, "available", return_value=False), \
                patch.object(self.preferences.store, "read", return_value=None), \
                patch.object(self.preferences.store, "update",
                             side_effect=RuntimeError("dashboard_preferences_unavailable")):
            disabled = self.http.get("/__test/preferences").json
            self.assertFalse(disabled["enabled"])
            self.assertEqual(disabled["pinned_paths"], [])
            unavailable = self.http.post("/__test/preferences", data={
                "path": "/dashboard/email", "action": "pin"})
        self.assertEqual(unavailable.status_code, 503)

        self.http = self.app.test_client()
        self._login("client")
        client = self.http.get("/__test/preferences").json
        self.assertNotIn("/dashboard/email", client["visible_paths"])
        self.assertNotIn("/dashboard/email", client["pinned_paths"])
        denied = self.http.post("/__test/preferences", data={
            "path": "/dashboard/email", "action": "pin"})
        self.assertEqual(denied.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
