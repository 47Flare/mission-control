"""G61 HTTP proof that persisted Hosting state controls a new composition.

The Hosting wheel is installed in the disposable G61 venv. Every record and
identity below is synthetic; no operational service or database is contacted.
"""
from __future__ import annotations

import html
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

from flask import session

from core.contracts import AuthorizationDecision, CoreServices, HostingContext, Identity
from core.dashboard import create_modular_dashboard_app
from core.plugin_state import SQLitePluginStateStore


SECRET = "synthetic-g61-hosting-plugin-admin-secret-key"
CSRF = "synthetic-g61-hosting-csrf-token-value-long-enough"
HOSTING_ID = "a" * 32


class _SyntheticHost:
    def current_identity(self):
        role = session.get("role")
        if role not in {"superadmin", "client", "delegado"}:
            return None
        return Identity("synthetic-" + role, session.get("account_id"), role, True)

    def authorize(self, request):
        identity = request.identity
        if identity is None:
            return AuthorizationDecision(False)
        if request.permission == "admin:plugins":
            return AuthorizationDecision(identity.role == "superadmin")
        if request.permission == "hosting:view":
            return AuthorizationDecision(
                identity.role == "client"
                and (request.hosting is None
                     or request.hosting.owner_account_id == identity.account_id))
        return AuthorizationDecision(False)

    def emit(self, *_args, **_kwargs):
        return None


class _SyntheticHostingReadPort:
    def __init__(self):
        self.records = [{
            "id": HOSTING_ID,
            "owner_account_id": "synthetic-account-a",
            "domain": "g61.synthetic.example",
            "site_type": "configured",
            "php_version": "8.2",
            "size_bytes": 2048,
            "nginx_active": True,
            "php_active": True,
            "php_configured": True,
            "collected_at": "2026-11-09T12:00:00+00:00",
            "server_name": "synthetic-host",
            "root": "must-not-be-rendered",
        }]

    def _current(self):
        account_id = session.get("account_id")
        return [row for row in self.records
                if row["owner_account_id"] == account_id]

    def list_for_current_account(self):
        return self._current()

    def get_for_current_account(self, hosting_id):
        return next((row for row in self._current() if row["id"] == hosting_id), None)


class G61HostingCommandCenterJourneyTests(unittest.TestCase):
    def setUp(self):
        self._checkout_root = Path(__file__).resolve().parents[1]
        self._saved_hosting_modules = {
            name: module for name, module in tuple(sys.modules.items())
            if name == "hosting_plugin" or name.startswith("hosting_plugin.")
        }
        for name in self._saved_hosting_modules:
            sys.modules.pop(name, None)
        self.addCleanup(self._restore_import_state)
        self.root = Path(__file__).resolve().parents[1] / "devdata"
        self.root.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="g61-hosting-state-", dir=self.root)
        self.addCleanup(self.temp.cleanup)
        self.store = SQLitePluginStateStore(Path(self.temp.name) / "plugin-state.sqlite")
        self.store.initialize_schema()
        self.host = _SyntheticHost()
        self.port = _SyntheticHostingReadPort()
        self.services = CoreServices(
            identity=self.host,
            authorization=self.host,
            audit=self.host,
            hosting_context=lambda hosting_id: (
                HostingContext(hosting_id, session["account_id"])
                if session.get("account_id") else None),
            plugin_ports={"hosting": self.port},
        )

    def compose(self):
        saved_path = list(sys.path)
        try:
            # The loader must see the installed wheel as the only importable
            # hosting_plugin package, even though Core is being exercised
            # from this checkout.
            sys.path[:] = [entry for entry in sys.path
                           if Path(entry or ".").resolve() != self._checkout_root]
            app = create_modular_dashboard_app(
                secret_key=SECRET,
                services=self.services,
                enabled_plugins={"hosting"},
                plugin_state_store=self.store,
                host_config={
                    "FLAREBO_LAB": "1",
                    "FLAREBO_PLUGIN_STATE_ROOT": str(Path(self.temp.name).resolve()),
                    "TESTING": True,
                },
            )
        finally:
            sys.path[:] = saved_path
        app.config["TESTING"] = True
        return app

    def _restore_import_state(self):
        for name in tuple(sys.modules):
            if name == "hosting_plugin" or name.startswith("hosting_plugin."):
                sys.modules.pop(name, None)
        sys.modules.update(self._saved_hosting_modules)

    @staticmethod
    def login(client, role):
        with client.session_transaction() as state:
            state["role"] = role
            state["csrf"] = CSRF
            if role == "client":
                state["account_id"] = "synthetic-account-a"

    def change(self, client, enabled, revision, key, csrf=CSRF):
        return client.post(
            "/dashboard/admin/plugins/hosting/state",
            json={"enabled": enabled, "expected_revision": revision,
                  "idempotency_key": key},
            headers={"X-CSRF-Token": csrf},
        )

    @staticmethod
    def plugin_payload(response):
        match = re.search(
            r'<script[^>]*id=["\']plugin-initial-data["\'][^>]*>(.*?)</script>',
            response.get_data(as_text=True), re.IGNORECASE | re.DOTALL)
        if match is None:
            raise AssertionError("plugin administration page omitted its initial state")
        return json.loads(html.unescape(match.group(1)))

    def test_superadmin_can_disable_and_reenable_hosting_only_on_new_compositions(self):
        first = self.compose()
        admin1 = first.test_client()
        self.login(admin1, "superadmin")
        client1 = first.test_client()
        self.login(client1, "client")

        self.assertEqual(first.test_client().get("/core/health").status_code, 200)
        self.assertEqual(first.extensions["47flare.plugin_manager"].states["hosting"], "enabled")
        self.assertIn("hosting.client", {
            item["key"] for item in first.extensions["47flare.plugin_manager"].menus})
        listing = client1.get("/dashboard/client/hosting")
        self.assertEqual(listing.status_code, 200)
        self.assertIn("g61.synthetic.example", listing.get_data(as_text=True))
        self.assertNotIn("must-not-be-rendered", listing.get_data(as_text=True))
        detail = client1.get(f"/dashboard/client/hosting/{HOSTING_ID}")
        self.assertEqual(detail.status_code, 200)

        client_admin = first.test_client()
        self.login(client_admin, "client")
        denied = self.change(client_admin, False, 0, "client-disable-hosting")
        self.assertEqual(denied.status_code, 403)
        bad_csrf = self.change(admin1, False, 0, "bad-csrf-disable", csrf="invalid")
        self.assertEqual(bad_csrf.status_code, 400)
        self.assertEqual(self.store.get("hosting").revision, 0)

        disabled = self.change(admin1, False, 0, "disable-hosting-g61")
        self.assertEqual(disabled.status_code, 200)
        self.assertEqual(disabled.get_json()["status"], "pending")
        desired = self.plugin_payload(admin1.get("/dashboard/admin/plugins"))
        hosting = next(row for row in desired["plugins"] if row["id"] == "hosting")
        self.assertEqual(hosting["status"]["desired"], "disabled")
        self.assertEqual(hosting["status"]["applied"], "enabled")
        # A running Flask composition is immutable and remains available.
        self.assertEqual(client1.get("/dashboard/client/hosting").status_code, 200)
        self.assertTrue(self.store.applied("hosting")["enabled"])

        second = self.compose()
        self.assertEqual(second.test_client().get("/core/health").status_code, 200)
        self.assertNotIn("hosting", second.extensions["47flare.plugin_manager"]._instances)
        self.assertNotIn("hosting.client", {
            item["key"] for item in second.extensions["47flare.plugin_manager"].menus})
        self.assertEqual(second.test_client().get("/dashboard/client/hosting").status_code, 404)
        self.assertFalse(self.store.applied("hosting")["enabled"])

        admin2 = second.test_client()
        self.login(admin2, "superadmin")
        reenabled = self.change(admin2, True, 1, "reenable-hosting-g61")
        self.assertEqual(reenabled.status_code, 200)
        self.assertEqual(reenabled.get_json()["status"], "pending")
        self.assertTrue(self.store.applied("hosting") is not None)
        self.assertFalse(self.store.applied("hosting")["enabled"])

        third = self.compose()
        client3 = third.test_client()
        self.login(client3, "client")
        self.assertEqual(third.test_client().get("/core/health").status_code, 200)
        self.assertEqual(third.extensions["47flare.plugin_manager"].states["hosting"], "enabled")
        self.assertIn("hosting.client", {
            item["key"] for item in third.extensions["47flare.plugin_manager"].menus})
        self.assertEqual(client3.get("/dashboard/client/hosting").status_code, 200)
        self.assertEqual(client3.get(
            f"/dashboard/client/hosting/{HOSTING_ID}").status_code, 200)
        self.assertTrue(self.store.applied("hosting")["enabled"])

        history = admin2.get("/dashboard/admin/plugins/hosting/history?limit=10")
        self.assertEqual(history.status_code, 200)
        self.assertEqual([entry["action"] for entry in history.get_json()["entries"]],
                         ["enable", "disable"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
