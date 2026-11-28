"""G61 Nexus wiring for Forge's desired plugin state store."""
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

from flask import Blueprint
from flask import Flask

from core import CORE_API_VERSION, create_core_app
from core.dashboard import create_modular_dashboard_app
from core.contracts import (AuthorizationDecision, CoreServices, Identity,
                            PluginManifest)
from core.plugins import PluginSource
from core.plugin_admin import _applied_state


class _Host:
    def current_identity(self):
        return Identity("synthetic-user", "synthetic-account", "superadmin")

    def authorize(self, _request):
        return AuthorizationDecision(True)

    def emit(self, *_args):
        return None


class _Plugin:
    def register(self, context):
        blueprint = Blueprint("g61_example", __name__)
        blueprint.add_url_rule("/g61-example", "index", lambda: "enabled")
        context.add_blueprint(blueprint, permission="example:view")
        context.add_permission("example:view")

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


class _Store:
    def __init__(self, desired, stale=False):
        self.desired = desired
        self.stale = stale
        self.applied_calls = []
        self.results = []
        self.persisted_states = {"example": "disabled"}
        self.path = Path(__file__).resolve().parents[1] / "devdata" / "g61-core-test" / "plugin-state.sqlite"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def snapshot(self, catalog_ids, default_enabled=()):
        self.catalog_ids = tuple(catalog_ids)
        self.default_enabled = set(default_enabled)
        return SimpleNamespace(revision=3, desired={"example": self.desired})

    def get(self, _plugin_id):
        return SimpleNamespace(enabled=self.desired, revision=0)

    def list(self):
        return ()

    def applied(self, _plugin_id):
        return None

    def history(self, *, limit=100):
        return ()

    def request_state(self, **_kwargs):
        raise AssertionError("store HTTP mutation is not part of this composition test")

    def record_applied_snapshot(self, snapshot, actual_manager_states, composition_id):
        self.assert_terminal_states(actual_manager_states)
        self.applied_calls.append((snapshot, dict(actual_manager_states), composition_id))
        result = not self.stale
        self.results.append(result)
        if result:
            self.persisted_states = dict(actual_manager_states)
        return result

    @staticmethod
    def assert_terminal_states(states):
        if any(state not in {"enabled", "disabled", "missing"}
               for state in states.values()):
            raise AssertionError("Nexus sent a non-terminal manager state to Forge")


class _ResourceRegistry:
    def __init__(self):
        self.lifecycle_calls = []

    def for_plugin(self, *_args, **_kwargs):
        return None

    def synchronize_lifecycle(self, states):
        self.lifecycle_calls.append(dict(states))


def _services(resource_registry=None):
    host = _Host()
    return CoreServices(identity=host, authorization=host, audit=host,
                        resource_registry=resource_registry)


def _source():
    return PluginSource(
        PluginManifest("example", "1.0.0", "g61_example:create_plugin",
                       api_min=CORE_API_VERSION, api_max=CORE_API_VERSION),
        _Plugin,
    )


class G61PluginStateCompositionTests(unittest.TestCase):
    def setUp(self):
        try:
            import core.plugin_admin  # noqa: F401
        except ModuleNotFoundError as exc:
            if exc.name != "core.plugin_admin":
                raise
            # Forge/Inter changes are integrated independently; provide the
            # declared helper contract when running this branch alone.
            import types
            module = types.ModuleType("core.plugin_admin")

            def register(app, *, state_store):
                app.extensions["47flare.plugin_state.store"] = state_store

            module.register_core_plugin_admin_routes = register
            self.admin_stub = patch.dict(sys.modules, {"core.plugin_admin": module})
            self.admin_stub.start()
            self.addCleanup(self.admin_stub.stop)

    def _compose(self, store, resource_registry=None):
        return create_core_app(
            secret_key="synthetic-g61-session-signing-key",
            services=_services(resource_registry), sources=(_source(),), trusted_plugins={"example"},
            enabled_plugins={"example"}, plugin_state_store=store,
            host_config={"FLAREBO_LAB": "1",
                         "FLAREBO_PLUGIN_STATE_ROOT": str(store.path.parent)})

    def test_desired_enabled_plugin_is_effectively_mounted_and_acknowledged(self):
        store, registry = _Store(True), _ResourceRegistry()
        app = self._compose(store, registry)
        self.assertEqual(app.test_client().get("/g61-example").status_code, 200)
        self.assertEqual(store.applied_calls[0][1], {"example": "enabled"})
        self.assertEqual(registry.lifecycle_calls, [{"example": True}])
        self.assertEqual(store.catalog_ids, ("example",))
        self.assertTrue(store.applied_calls[0][2])
        self.assertEqual(app.extensions["47flare.plugin_manager"].applied_composition_id,
                         app.extensions["47flare.plugin_state.composition_id"])

    def test_desired_disabled_plugin_is_effectively_absent_and_acknowledged(self):
        store = _Store(False)
        app = self._compose(store)
        self.assertEqual(app.test_client().get("/g61-example").status_code, 404)
        self.assertEqual(store.applied_calls[0][1], {"example": "disabled"})

    def test_stale_snapshot_cas_does_not_claim_applied(self):
        store = _Store(True, stale=True)
        with self.assertRaisesRegex(RuntimeError, "changed during composition"):
            self._compose(store)
        self.assertEqual(len(store.applied_calls), 1)
        self.assertEqual(store.results, [False])
        self.assertEqual(store.persisted_states, {"example": "disabled"})

    def test_state_store_is_rejected_outside_explicit_lab_host(self):
        store = _Store(True)
        with self.assertRaisesRegex(ValueError, "explicit lab host"):
            create_core_app(
                secret_key="synthetic-g61-session-signing-key",
                services=_services(), sources=(_source(),),
                trusted_plugins={"example"}, plugin_state_store=store,
                host_config={"FLAREBO_LAB": "0",
                             "FLAREBO_PLUGIN_STATE_ROOT": str(store.path.parent)})
        self.assertEqual(store.applied_calls, [])

    def test_composition_id_is_exposed_only_after_successful_cas(self):
        store = _Store(True)
        app = self._compose(store)
        self.assertEqual(app.extensions["47flare.plugin_state.composition_id"],
                         store.applied_calls[0][2])

    def test_applied_state_uses_confirmed_manager_composition_when_extension_is_missing(self):
        app = Flask(__name__)
        manager = SimpleNamespace(applied_composition_id="runtime-compose")
        store = SimpleNamespace(applied=lambda _plugin_id: {
            "enabled": True, "composition_id": "runtime-compose"})
        with app.app_context():
            self.assertEqual(_applied_state(store, "example", manager), "enabled")

    def test_applied_state_stays_unknown_when_runtime_compositions_disagree(self):
        app = Flask(__name__)
        app.extensions["47flare.plugin_state.composition_id"] = "app-compose"
        manager = SimpleNamespace(applied_composition_id="manager-compose")
        store = SimpleNamespace(applied=lambda _plugin_id: {
            "enabled": True, "composition_id": "app-compose"})
        with app.app_context():
            self.assertEqual(_applied_state(store, "example", manager), "unknown")

    def test_modular_dashboard_passes_store_opt_in_through_composition(self):
        store = _Store(False)
        app = create_modular_dashboard_app(
            secret_key="synthetic-g61-session-signing-key",
            services=_services(), plugin_state_store=store,
            host_config={"FLAREBO_LAB": "1",
                         "FLAREBO_PLUGIN_STATE_ROOT": str(store.path.parent)})
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertTrue(store.catalog_ids)
        self.assertEqual(len(store.applied_calls), 1)

    def test_non_serving_worker_composition_does_not_acknowledge_applied_state(self):
        store = _Store(False)
        registry = _ResourceRegistry()
        app = create_modular_dashboard_app(
            secret_key="synthetic-g61-session-signing-key",
            services=_services(registry), plugin_state_store=store,
            acknowledge_plugin_state=False,
            host_config={"FLAREBO_LAB": "1",
                         "FLAREBO_PLUGIN_STATE_ROOT": str(store.path.parent)})
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertEqual(store.applied_calls, [])
        self.assertNotIn("47flare.plugin_state.pending", app.extensions)
        self.assertEqual(registry.lifecycle_calls, [])

    def test_non_authoritative_core_composition_does_not_change_provider_lifecycle(self):
        registry = _ResourceRegistry()
        app = create_core_app(
            secret_key="synthetic-g61-session-signing-key",
            services=_services(registry), sources=(_source(),), trusted_plugins={"example"},
            enabled_plugins={"example"},
            synchronize_resource_registry_lifecycle=False,
            host_config={"FLAREBO_LAB": "1"})
        self.assertEqual(app.test_client().get("/g61-example").status_code, 200)
        self.assertEqual(registry.lifecycle_calls, [])
        self.assertIs(app.extensions["47flare.resource_registry"], registry)


if __name__ == "__main__":
    unittest.main(verbosity=2)
