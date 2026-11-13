"""HTTP journeys for the synthetic Core plugin command center (G61 Prism).

All requests run against freshly composed Flask apps and an explicitly created,
temporary SQLite plugin-state database. No legacy Dashboard, network services,
installed plugin distributions, or real credentials are involved.
"""
from __future__ import annotations

import html
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from flask import Blueprint, session

import core.dashboard as core_dashboard
from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.dashboard import create_modular_dashboard_app
from core.plugin_sources import PluginDistributionSpec
from core.plugin_state import SQLitePluginStateStore


CSRF_SESSION_KEY = "csrf"
CSRF_HEADER = "X-CSRF-Token"
CSRF_VALUE = "synthetic-g61-csrf-token-value-long-enough-0123456789"
SECRET_KEY = "synthetic-g61-command-center-session-secret"


class _SyntheticHost:
    """Session-backed identity and deny-by-default role authorization."""

    def current_identity(self):
        role = session.get("synthetic_role")
        if role not in {"superadmin", "client", "delegado"}:
            return None
        return Identity("synthetic-" + role, "synthetic-account", role, True)

    def authorize(self, request):
        identity = request.identity
        return AuthorizationDecision(
            bool(identity and identity.role == "superadmin"))

    def emit(self, *_args, **_kwargs):
        return None


class _SyntheticPermissionLifecycle:
    def __init__(self):
        self.revoked = []

    def revoke_plugin_permissions(self, plugin_id, actor_ref):
        self.revoked.append((plugin_id, actor_ref))


class _ReportsPlugin:
    """A minimal synthetic distribution used only to exercise dependency rules."""

    def register(self, context):
        blueprint = Blueprint("g61_reports_plugin", __name__)
        blueprint.add_url_rule("/reports/health", "health", lambda: "ok")
        context.add_blueprint(blueprint, permission="reports:view")

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


REPORTS_SPEC = PluginDistributionSpec(
    name="reports",
    distribution_name="47flare-g61-synthetic-reports",
    entry_point_name="reports",
    entry_point_value="g61_reports:create_plugin",
    module_name="g61_reports",
    manifest_path="g61_reports/manifest.json",
    port_keys=(),
)

REPORTS_MANIFEST = {
    "name": "reports",
    "version": "1.0.0",
    "entrypoint": "g61_reports:create_plugin",
    "api_min": "1.1.0",
    "api_max": "1.1.0",
    "dependencies": ["ticker"],
}


class G61PluginCommandCenterE2ETests(unittest.TestCase):
    def setUp(self):
        temp_root = Path(__file__).resolve().parents[1] / "devdata"
        # dev/test.ps1 installs a process-local TEMP root inside its ignored
        # .venv sandbox. Keep the SQLite file under that active runner root.
        import tempfile
        temp_root = Path(tempfile.gettempdir()).resolve()
        temp_root.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(
            prefix="g61-plugin-http-", dir=temp_root)
        self.addCleanup(self._tmp.cleanup)
        self.store = SQLitePluginStateStore(
            Path(self._tmp.name) / "plugin-state.sqlite")
        self.store.initialize_schema()
        self.host = _SyntheticHost()
        self.permission_lifecycle = _SyntheticPermissionLifecycle()
        self.services = CoreServices(
            identity=self.host,
            authorization=self.host,
            audit=self.host,
            plugin_ports={},
            plugin_permission_lifecycle=self.permission_lifecycle,
        )

    def compose(self, *, additional_plugin_specs=()):
        app = create_modular_dashboard_app(
            secret_key=SECRET_KEY,
            services=self.services,
            plugin_state_store=self.store,
            additional_plugin_specs=additional_plugin_specs,
            host_config={"FLAREBO_LAB": "1", "TESTING": True,
                         "FLAREBO_PLUGIN_STATE_ROOT": str(self.store.path.parent.resolve())},
            template_folder=str(Path(core_dashboard.__file__).resolve().parents[1]
                                / "templates"),
            allow_source_tree=True,
        )
        app.config["TESTING"] = True
        return app

    @staticmethod
    def login(client, role="superadmin"):
        with client.session_transaction() as current_session:
            current_session["synthetic_role"] = role
            current_session[CSRF_SESSION_KEY] = CSRF_VALUE

    def admin_client(self, app):
        client = app.test_client()
        self.login(client)
        return client

    @staticmethod
    def set_state(client, plugin_id, enabled, expected_revision, key,
                  csrf=CSRF_VALUE):
        return client.post(
            f"/dashboard/admin/plugins/{plugin_id}/state",
            json={"enabled": enabled,
                  "expected_revision": expected_revision,
                  "idempotency_key": key},
            headers={CSRF_HEADER: csrf},
        )

    @staticmethod
    def plugin_row(response, plugin_id="ticker"):
        payload = G61PluginCommandCenterE2ETests.initial_payload(response)
        if not isinstance(payload, dict) or not isinstance(payload.get("plugins"), list):
            raise AssertionError("plugin list response must contain a plugins array")
        matches = [row for row in payload["plugins"] if row.get("id") == plugin_id]
        if len(matches) != 1:
            raise AssertionError(f"expected one catalog row for {plugin_id!r}")
        return matches[0]

    @staticmethod
    def initial_payload(response):
        match = re.search(
            r'<script[^>]*id=["\']plugin-initial-data["\'][^>]*>(.*?)</script>',
            response.get_data(as_text=True), re.IGNORECASE | re.DOTALL)
        if match is None:
            raise AssertionError("plugin admin HTML must embed #plugin-initial-data JSON")
        return json.loads(html.unescape(match.group(1)))

    def test_http_permissions_csrf_revision_idempotency_and_history(self):
        app = self.compose()
        admin = self.admin_client(app)
        listed = admin.get("/dashboard/admin/plugins")
        self.assertEqual(listed.status_code, 200)
        self.assertIsInstance(self.initial_payload(listed).get("csrf"), str)
        initial = self.plugin_row(listed)
        self.assertEqual(initial["status"]["desired"], "disabled")
        self.assertEqual(initial["status"]["applied"], "disabled")
        self.assertEqual(initial["revision"], 0)

        for role in ("client", "delegado"):
            with self.subTest(role=role):
                client = app.test_client()
                self.login(client, role)
                self.assertEqual(client.get("/dashboard/admin/plugins").status_code,
                                 403)
                denied = self.set_state(client, "ticker", True, 0,
                                        f"denied-{role}")
                self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.store.get("ticker").revision, 0)

        bad_csrf = self.set_state(admin, "ticker", True, 0, "bad-csrf-key",
                                  csrf="invalid-synthetic-token")
        self.assertEqual(bad_csrf.status_code, 400)
        self.assertEqual(self.store.get("ticker").revision, 0)

        enabled = self.set_state(admin, "ticker", True, 0, "enable-ticker-001")
        self.assertEqual(enabled.status_code, 200)
        self.assertTrue(enabled.get_json()["changed"])
        self.assertEqual(enabled.get_json()["revision"], 1)
        self.assertEqual(enabled.get_json()["status"], "pending")

        replay = self.set_state(admin, "ticker", True, 0, "enable-ticker-001")
        self.assertEqual(replay.status_code, 200)
        self.assertFalse(replay.get_json()["changed"])
        self.assertEqual(replay.get_json()["revision"], 1)

        stale = self.set_state(admin, "ticker", False, 0, "stale-ticker-001")
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(self.store.get("ticker").revision, 1)

        collision = self.set_state(admin, "ticker", False, 1,
                                   "enable-ticker-001")
        self.assertEqual(collision.status_code, 409)

        history = admin.get("/dashboard/admin/plugins/ticker/history?limit=5")
        self.assertEqual(history.status_code, 200)
        events = history.get_json().get("entries")
        self.assertIsInstance(events, list)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["plugin_id"], "ticker")
        self.assertEqual(events[0]["revision"], 1)
        self.assertEqual(events[0]["action"], "enable")
        self.assertEqual(events[0]["previous_state"], "disabled")
        self.assertEqual(events[0]["desired_state"], "enabled")
        # History reflects applied state at event time; the first event is
        # pending and therefore has no applied-state snapshot for that event.
        self.assertEqual(events[0]["applied_state"], "unknown")
        self.assertEqual(events[0]["status"], "pending")
        self.assertEqual(events[0]["result"], "pending")
        self.assertIn("version", events[0])
        self.assertTrue(events[0]["actor_id"])
        self.assertNotEqual(events[0]["actor_id"], "synthetic-superadmin")
        self.assertNotIn("synthetic-superadmin", events[0]["actor_id"])

    def test_admin_ui_keeps_disable_available_for_problem_states(self):
        source = (Path(core_dashboard.__file__).resolve().parents[1]
                  / "static" / "admin_plugins.js").read_text(encoding="utf-8")
        self.assertIn("const requestingEnable = desiredState !== 'enabled';", source)
        self.assertIn("requestingEnable && (", source)
        self.assertIn("plugin.pending === true && requestingEnable", source)

    def test_history_endpoint_filters_by_plugin_before_limit(self):
        catalog = {"base": (), "reports": ("base",)}
        base_state = self.store.request_state(
            plugin_id="base", enabled=True, expected_revision=0,
            idempotency_key="history-test-base-on", actor_id="synthetic-admin",
            request_id="history-test-base-on", dependencies=catalog)
        self.store.request_state(
            plugin_id="reports", enabled=True, expected_revision=0,
            idempotency_key="history-test-reports-on", actor_id="synthetic-admin",
            request_id="history-test-reports-on", dependencies=catalog)
        self.store.request_state(
            plugin_id="reports", enabled=False, expected_revision=1,
            idempotency_key="history-test-reports-off", actor_id="synthetic-admin",
            request_id="history-test-reports-off", dependencies=catalog)
        state = True
        revision = base_state.state.revision
        for index in range(500):
            state = not state
            key = f"history-test-base-{index:03d}"
            self.store.request_state(
                plugin_id="base", enabled=state, expected_revision=revision,
                idempotency_key=key, actor_id="synthetic-admin",
                request_id=key, dependencies=catalog)
            revision += 1

        app = self.compose_with_synthetic_reports()
        admin = self.admin_client(app)
        response = admin.get("/dashboard/admin/plugins/reports/history?limit=2")
        self.assertEqual(response.status_code, 200)
        events = response.get_json()["entries"]
        self.assertEqual([entry["action"] for entry in events], ["disable", "enable"])

    def test_dependency_blocks_desired_change_without_mutating_revision(self):
        app = self.compose_with_synthetic_reports()
        admin = self.admin_client(app)
        response = self.set_state(admin, "reports", True, 0,
                                  "enable-reports-before-ticker")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.store.get("reports").revision, 0)
        self.assertFalse(self.store.get("reports").enabled)
        history = admin.get("/dashboard/admin/plugins/reports/history?limit=10")
        self.assertEqual(history.status_code, 200)
        events = history.get_json().get("entries")
        self.assertEqual(events, [])

    def compose_with_synthetic_reports(self):
        verified = object()
        with patch("core.plugin_sources.resolve_installed_plugin",
                   return_value=verified), \
             patch("core.plugin_sources.read_verified_manifest",
                   return_value=REPORTS_MANIFEST), \
             patch("core.plugin_sources.load_verified_plugin",
                   return_value=_ReportsPlugin()):
            return self.compose(additional_plugin_specs=(REPORTS_SPEC,))

    def test_desired_state_waits_for_a_new_composition_to_apply(self):
        first = self.compose()
        admin = self.admin_client(first)
        self.assertEqual(first.test_client().get("/core/health").status_code, 200)
        self.assertEqual(first.test_client().get("/admin/ticker/status").status_code,
                         404)

        accepted = self.set_state(admin, "ticker", True, 0, "enable-for-compose")
        self.assertEqual(accepted.status_code, 200)
        desired_view = self.plugin_row(admin.get("/dashboard/admin/plugins"))
        self.assertEqual(desired_view["status"]["desired"], "enabled")
        self.assertEqual(desired_view["status"]["applied"], "disabled")
        self.assertTrue(desired_view["pending"])
        self.assertEqual(first.test_client().get("/admin/ticker/status").status_code,
                         404)
        self.assertFalse(self.store.applied("ticker")["enabled"])

        second = self.compose()
        self.assertEqual(second.test_client().get("/core/health").status_code, 200)
        # Ticker is configured but has no operational adapters, so its own
        # status endpoint reports not-ready while proving the route is mounted.
        second_admin = self.admin_client(second)
        self.assertEqual(second_admin.get("/admin/ticker/status").status_code, 503)
        self.assertTrue(self.store.applied("ticker")["enabled"])

        disabled = self.set_state(second_admin, "ticker", False, 1,
                                  "disable-for-compose")
        self.assertEqual(disabled.status_code, 200)
        self.assertEqual(self.permission_lifecycle.revoked[0][0], "ticker")
        pending_disable = self.plugin_row(
            second_admin.get("/dashboard/admin/plugins"))
        self.assertEqual(pending_disable["status"]["desired"], "disabled")
        self.assertEqual(pending_disable["status"]["applied"], "enabled")
        self.assertTrue(pending_disable["pending"])
        # The running composition is immutable; only a later app reflects it.
        self.assertEqual(second_admin.get("/admin/ticker/status").status_code, 503)
        self.assertTrue(self.store.applied("ticker")["enabled"])

        third = self.compose()
        self.assertEqual(third.test_client().get("/core/health").status_code, 200)
        self.assertEqual(third.test_client().get("/admin/ticker/status").status_code,
                         404)
        self.assertFalse(self.store.applied("ticker")["enabled"])

    def test_failed_composition_does_not_advance_applied_state(self):
        initial = self.compose()
        self.assertEqual(initial.test_client().get("/core/health").status_code, 200)
        applied_before = self.store.applied("ticker")
        admin = self.admin_client(initial)
        self.assertEqual(self.set_state(admin, "ticker", True, 0,
                                        "enable-then-fail-compose").status_code, 200)
        self.assertEqual(self.store.applied("ticker"), applied_before)

        with patch("core.dashboard.create_core_app",
                   side_effect=RuntimeError("synthetic composition failure")):
            with self.assertRaisesRegex(RuntimeError, "synthetic composition failure"):
                self.compose()
        self.assertEqual(self.store.applied("ticker"), applied_before)
        self.assertEqual(initial.test_client().get("/core/health").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
