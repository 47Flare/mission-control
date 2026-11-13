"""Synthetic HTTP tests for the G62 typed lifecycle request boundary."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from flask import Flask, session

from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            CoreServices, Identity)
from core.app import create_core_app
from core.administration import AdministrationStore
from core.events import CoreEventStore
from core.local_auth import LocalAuthStore
from core.plugin_lifecycle import (ApprovedArtifact, InstalledArtifact,
                                   SQLitePluginLifecycleStore)
from core.plugin_lifecycle_admin import register_core_plugin_lifecycle_routes
from core.plugin_state import SQLitePluginStateStore


CSRF_TOKEN = "synthetic-g62-csrf-token-with-sufficient-length"
SECRET = "synthetic-g62-admin-session-secret-long-enough"


class _SyntheticIdentity:
    def current_identity(self):
        role = session.get("role")
        if role not in {"superadmin", "client", "delegado"}:
            return None
        return Identity("synthetic-subject-" + role, "synthetic-account", role, True)


class _SyntheticAuthorization:
    def authorize(self, request: AuthorizationRequest):
        return AuthorizationDecision(
            bool(request.identity and request.identity.role == "superadmin"))


class _SyntheticCSRF:
    def token(self):
        return CSRF_TOKEN

    def validate_current_request(self):
        from flask import request
        return request.headers.get("X-CSRF-Token") == CSRF_TOKEN


class G62PluginLifecycleAdminTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(
            prefix="g62-plugin-admin-", dir=tempfile.gettempdir())
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.store = SQLitePluginLifecycleStore(
            self.root / "operations.sqlite")
        self.store.initialize_schema()
        self.artifact = ApprovedArtifact(
            artifact_id="demo-1.0.0-wheel",
            plugin_id="demo",
            version="1.0.0",
            core_api_min="1.1.0",
            core_api_max="1.1.0",
            sha256="a" * 64,
            distribution_name="47flare-demo-plugin",
            module_name="flare_demo_plugin",
            entry_point_name="demo",
            manifest_path="flare_demo_plugin/manifest.json",
            source_key="demo/1.0.0/demo.whl",
            dependencies=(),
            entry_point="flare_demo_plugin:create_plugin",
        )
        self.installed = {}
        app = Flask(__name__)
        app.secret_key = SECRET
        app.config.update(
            TESTING=True,
            FLAREBO_LAB="1",
            FLAREBO_PLUGIN_LIFECYCLE_ROOT=str(self.root),
        )
        identity = _SyntheticIdentity()
        authorization = _SyntheticAuthorization()
        app.extensions["47flare.plugin_manager"] = SimpleNamespace(
            services=SimpleNamespace(identity=identity, authorization=authorization))
        app.extensions["47flare.csrf"] = _SyntheticCSRF()
        register_core_plugin_lifecycle_routes(
            app,
            store=self.store,
            approved_artifacts=(self.artifact,),
            installed_provider=lambda: dict(self.installed),
        )
        self.app = app

    def login(self, client, role="superadmin"):
        with client.session_transaction() as current_session:
            current_session["role"] = role

    def post_operation(self, client, payload=None, *, csrf=CSRF_TOKEN):
        body = payload or {
            "action": "install",
            "artifact_id": self.artifact.artifact_id,
            "expected_revision": self.store.revision(),
            "idempotency_key": "synthetic-g62-idempotency-001",
        }
        headers = {"X-CSRF-Token": csrf} if csrf is not None else {}
        return client.post(
            "/dashboard/admin/plugin-lifecycle/plugins/demo/operations",
            json=body,
            headers=headers,
        )

    def test_get_is_read_only_and_lists_only_approved_metadata(self):
        client = self.app.test_client()
        self.login(client)
        before = self.store.revision()
        response = client.get("/dashboard/admin/plugin-lifecycle/status")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["revision"], before)
        self.assertEqual(payload["catalog"][0]["artifact_id"], self.artifact.artifact_id)
        self.assertNotIn("source_key", response.get_data(as_text=True))
        self.assertNotIn("wheel.whl", response.get_data(as_text=True))
        self.assertEqual(self.store.history(), ())

    def test_superadmin_csrf_queues_typed_intent_without_running_executor(self):
        client = self.app.test_client()
        self.login(client)
        response = self.post_operation(client)
        self.assertEqual(response.status_code, 202)
        payload = response.get_json()
        self.assertEqual(payload["state"], "queued")
        self.assertEqual(payload["artifact_id"], self.artifact.artifact_id)
        self.assertNotIn("path", response.get_data(as_text=True).lower())
        self.assertNotIn("executor", self.app.extensions)
        history = self.store.history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0].action, "install")
        self.assertEqual(history[0].actor_ref.startswith("admin-"), True)

    def test_unauthenticated_client_and_delegate_are_denied(self):
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get(
            "/dashboard/admin/plugin-lifecycle/status").status_code, 401)
        for role in ("client", "delegado"):
            client = self.app.test_client()
            self.login(client, role)
            self.assertEqual(client.get(
                "/dashboard/admin/plugin-lifecycle/status").status_code, 403)
            self.assertEqual(self.post_operation(client).status_code, 403)
        self.assertEqual(self.store.history(), ())

    def test_invalid_csrf_or_unexpected_path_fields_are_rejected(self):
        client = self.app.test_client()
        self.login(client)
        self.assertEqual(self.post_operation(client, csrf="bad").status_code, 400)
        body = {
            "action": "install",
            "artifact_id": self.artifact.artifact_id,
            "expected_revision": self.store.revision(),
            "idempotency_key": "synthetic-g62-idempotency-001",
            "path": "C:/untrusted/plugin.whl",
        }
        self.assertEqual(self.post_operation(client, body).status_code, 400)
        self.assertEqual(self.store.history(), ())

    def test_stale_global_revision_is_rejected(self):
        client = self.app.test_client()
        self.login(client)
        first = self.post_operation(client)
        self.assertEqual(first.status_code, 202)
        stale = self.post_operation(client, {
            "action": "install",
            "artifact_id": self.artifact.artifact_id,
            "expected_revision": 0,
            "idempotency_key": "synthetic-g62-idempotency-002",
        })
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(len(self.store.history()), 1)

    def test_core_factory_prevalidates_then_registers_lab_lifecycle_routes(self):
        services = CoreServices(
            identity=_SyntheticIdentity(),
            authorization=_SyntheticAuthorization(),
            audit=SimpleNamespace(emit=lambda *_args, **_kwargs: None),
        )
        app = create_core_app(
            secret_key=SECRET,
            services=services,
            host_config={
                "FLAREBO_LAB": "1",
                "FLAREBO_PLUGIN_LIFECYCLE_ROOT": str(self.root),
                "TESTING": True,
            },
            plugin_lifecycle_store=self.store,
            approved_plugin_artifacts=(self.artifact,),
            lifecycle_installed_provider=lambda: {},
        )
        client = app.test_client()
        self.login(client)
        response = client.get("/dashboard/admin/plugin-lifecycle/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(client.get("/core/health").status_code, 200)

    def test_core_lifecycle_removal_revokes_event_consumers_when_store_is_composed(self):
        core_path = self.root / "event-core.sqlite3"
        LocalAuthStore(core_path,
            rate_limit_key=b"synthetic-event-lifecycle-rate-limit-key").initialize_schema()
        AdministrationStore(core_path).initialize_schema()
        events = CoreEventStore(core_path)
        events.publish("demo.record.created", subject_ref="record-1",
                       producer="demo", idempotency_key="event-before-remove")
        events.reconcile_subscriptions("demo", desired_event_types={"demo.record.created"},
            approved_event_types={"demo.record.created"}, actor_ref="admin-subject")
        services = CoreServices(
            identity=_SyntheticIdentity(),
            authorization=_SyntheticAuthorization(),
            audit=SimpleNamespace(emit=lambda *_args, **_kwargs: None),
        )
        app = create_core_app(
            secret_key=SECRET, services=services,
            host_config={"FLAREBO_LAB": "1",
                         "FLAREBO_PLUGIN_LIFECYCLE_ROOT": str(self.root),
                         "TESTING": True},
            plugin_lifecycle_store=self.store,
            approved_plugin_artifacts=(self.artifact,),
            lifecycle_installed_provider=lambda: {
                "demo": InstalledArtifact("demo", self.artifact.artifact_id,
                                          self.artifact.version)},
            event_lifecycle_store=events)
        service = app.extensions["47flare.plugin_lifecycle.service"]
        service.submit(plugin_id="demo", action="remove", target_artifact_id=None,
            expected_revision=0,
            installed={"demo": InstalledArtifact("demo", self.artifact.artifact_id,
                                                  self.artifact.version)},
            actor_ref="admin-subject-1234567", idempotency_key="remove-with-events-001")
        self.assertEqual(events.subscription_snapshot()[0]["enabled"], 0)
        self.assertEqual(events.subscription_history(plugin_id="demo")[0]["action"],
                         "disabled")

    def test_g61_plugins_page_and_g62_lifecycle_api_compose_together(self):
        state_store = SQLitePluginStateStore(self.root / "plugin-state.sqlite")
        state_store.initialize_schema()
        services = CoreServices(
            identity=_SyntheticIdentity(),
            authorization=_SyntheticAuthorization(),
            audit=SimpleNamespace(emit=lambda *_args, **_kwargs: None),
        )
        app = create_core_app(
            secret_key=SECRET,
            services=services,
            host_config={
                "FLAREBO_LAB": "1",
                "FLAREBO_PLUGIN_STATE_ROOT": str(self.root),
                "FLAREBO_PLUGIN_LIFECYCLE_ROOT": str(self.root),
                "TESTING": True,
            },
            plugin_state_store=state_store,
            plugin_lifecycle_store=self.store,
            approved_plugin_artifacts=(self.artifact,),
            lifecycle_installed_provider=lambda: {},
        )
        client = app.test_client()
        self.login(client)
        page = client.get("/dashboard/admin/plugins")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'id="plugin-lifecycle"', page.data)
        status = client.get("/dashboard/admin/plugin-lifecycle/status")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.get_json()["catalog"][0]["artifact_id"],
                         self.artifact.artifact_id)
        script = client.get("/dashboard/admin/plugins.js")
        self.assertEqual(script.status_code, 200)
        self.assertIn(b"plugin-lifecycle", script.data)
        self.assertEqual(client.get("/core/health").status_code, 200)


if __name__ == "__main__":
    unittest.main()
