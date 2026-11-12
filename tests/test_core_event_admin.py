from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, session

from core.administration import AdministrationStore
from core.app import create_core_app
from core.contracts import (AuthorizationDecision, Identity,
                            PluginManifest, CORE_API_VERSION)
from core.csrf import SessionCSRF
from core.event_admin import register_core_event_subscription_admin_routes
from core.events import CoreEventStore
from core.local_auth import LocalAuthStore
from core.plugin_state import SQLitePluginStateStore
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource


class _IdentityService:
    def current_identity(self):
        role = session.get("role")
        if role not in {"superadmin", "client", "delegate"}:
            return None
        return Identity("synthetic-admin-subject", "synthetic-account", role, True)


class _Authorization:
    def authorize(self, request):
        return AuthorizationDecision(
            request.identity is not None and request.identity.role == "superadmin")


class _NoopPlugin:
    def register(self, _context):
        return None

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


class CoreEventAdminTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-event-admin-lab-")
        self.db_path = Path(self.temp.name) / "core.sqlite3"
        auth = LocalAuthStore(self.db_path,
            rate_limit_key=b"core-event-admin-lab-rate-key-32-bytes")
        auth.initialize_schema()
        self.admin_store = AdministrationStore(self.db_path)
        self.admin_store.initialize_schema()
        self.events = CoreEventStore(self.db_path)
        self.host = SimpleNamespace(identity=_IdentityService(), authorization=_Authorization())
        self.source = PluginSource(
            manifest_from_mapping({"name": "example", "version": "1.0.0",
                "entrypoint": "example:create_plugin",
                "api_min": "1.1.0", "api_max": "1.1.0",
                "event_subscriptions": ["core.account.updated", "example.record.changed"]}),
            lambda: None)
        self.manager = SimpleNamespace(sources={"example": self.source},
            trusted_plugins={"example"}, states={"example": "enabled"},
            services=self.host)
        self.app = Flask(__name__, template_folder=str(
            Path(__file__).resolve().parents[1] / "templates"))
        self.app.secret_key = "synthetic-event-admin-secret-key-long-enough"
        self.app.config.update(TESTING=True, FLAREBO_LAB="1")
        self.app.extensions["47flare.plugin_manager"] = self.manager
        self.app.extensions["47flare.csrf"] = SessionCSRF()
        register_core_event_subscription_admin_routes(self.app,
            event_store=self.events,
            approved_event_subscriptions={"example": {
                "core.account.updated", "example.record.changed"}})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def _login(self, role="superadmin"):
        with self.client.session_transaction() as current:
            current["role"] = role
            current["_core_csrf_token"] = "synthetic-csrf-token-long-enough-123456"

    def _post(self, *, event_types=(), csrf=True):
        data = {"event_type": list(event_types)}
        if csrf:
            data["csrf_token"] = "synthetic-csrf-token-long-enough-123456"
        return self.client.post("/dashboard/admin/event-subscriptions/example", data=data)

    def test_routes_require_superadmin_and_csrf(self):
        self.assertEqual(self.client.get("/dashboard/admin/event-subscriptions").status_code, 401)
        self._login("client")
        self.assertEqual(self.client.get("/dashboard/admin/event-subscriptions").status_code, 403)
        self.assertEqual(self._post(event_types=("core.account.updated",)).status_code, 403)
        self._login()
        self.assertEqual(self._post(event_types=("core.account.updated",), csrf=False).status_code, 400)
        self.assertEqual(self.events.subscription_snapshot(), ())

    def test_superadmin_can_apply_only_declared_host_approved_types(self):
        self._login()
        page = self.client.get("/dashboard/admin/event-subscriptions")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Subscriptions de eventos", page.data)
        self.assertEqual(self.events.subscription_snapshot(), ())
        rejected = self._post(event_types=("core.unapproved",))
        self.assertEqual(rejected.status_code, 400)
        accepted = self._post(event_types=("core.account.updated",))
        self.assertEqual(accepted.status_code, 303)
        row, = self.events.subscription_snapshot()
        self.assertEqual((row["plugin_id"], row["event_type"], row["enabled"]),
                         ("example", "core.account.updated", 1))
        with closing(sqlite3.connect(self.db_path)) as db:
            actor_ref = db.execute("SELECT actor_ref FROM core_event_subscription_audit").fetchone()[0]
        self.assertNotIn("synthetic-admin-subject", actor_ref)
        history_page = self.client.get("/dashboard/admin/event-subscriptions")
        self.assertIn(b"example.record.changed", history_page.data)
        self.assertIn(actor_ref.encode("ascii"), history_page.data)

    def test_disabled_plugin_can_revoke_but_cannot_enable_subscription(self):
        self._login()
        self.assertEqual(self._post(event_types=("core.account.updated",)).status_code, 303)
        self.manager.states["example"] = "disabled"
        self.assertEqual(self._post(event_types=("example.record.changed",)).status_code, 409)
        self.assertEqual(self._post(event_types=()).status_code, 303)
        self.assertTrue(all(not row["enabled"] for row in self.events.subscription_snapshot()))

    def test_registration_requires_explicit_lab_or_standalone_and_allowlist(self):
        other = Flask("other")
        other.secret_key = self.app.secret_key
        other.extensions["47flare.plugin_manager"] = self.manager
        with self.assertRaisesRegex(ValueError, "explicit host"):
            register_core_event_subscription_admin_routes(other, event_store=self.events,
                approved_event_subscriptions={"example": set()})
        with self.assertRaisesRegex(ValueError, "host allowlist"):
            register_core_event_subscription_admin_routes(self.app, event_store=self.events,
                approved_event_subscriptions=None)

    def test_core_factory_mounts_event_admin_only_when_host_opts_in(self):
        state_path = Path(self.temp.name) / "plugin-state.sqlite"
        state_store = SQLitePluginStateStore(state_path)
        state_store.initialize_schema()
        source = PluginSource(PluginManifest(
            "example", "1.0.0", "example:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION,
            event_subscriptions=("example.record.changed",)), _NoopPlugin)
        services = SimpleNamespace(identity=_IdentityService(),
            authorization=_Authorization(), audit=SimpleNamespace(emit=lambda *_args: None),
            plugin_ports={}, plugin_permission_lifecycle=None)
        app = create_core_app(secret_key=self.app.secret_key, services=services,
            sources=(source,), enabled_plugins={"example"}, trusted_plugins={"example"},
            plugin_state_store=state_store,
            event_subscription_store=self.events,
            approved_event_subscriptions={"example": {"example.record.changed"}},
            host_config={"FLAREBO_LAB": "1",
                         "FLAREBO_PLUGIN_STATE_ROOT": self.temp.name})
        self.assertTrue(app.extensions["47flare.event_subscription_admin.enabled"])
        self.assertEqual(app.test_client().get(
            "/dashboard/admin/event-subscriptions").status_code, 401)

    def test_invalid_host_allowlist_is_rejected_before_plugin_loader_runs(self):
        loaded = []
        source = PluginSource(PluginManifest(
            "example", "1.0.0", "example:create_plugin",
            api_min=CORE_API_VERSION, api_max=CORE_API_VERSION),
            lambda: loaded.append(True))
        services = SimpleNamespace(identity=_IdentityService(),
            authorization=_Authorization(), audit=SimpleNamespace(emit=lambda *_args: None),
            plugin_ports={}, plugin_permission_lifecycle=None)
        with self.assertRaisesRegex(ValueError, "allowlist"):
            create_core_app(secret_key=self.app.secret_key, services=services,
                sources=(source,), enabled_plugins={"example"}, trusted_plugins={"example"},
                event_subscription_store=self.events,
                approved_event_subscriptions={"example": {"*"}},
                host_config={"FLAREBO_LAB": "1"})
        self.assertEqual(loaded, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
