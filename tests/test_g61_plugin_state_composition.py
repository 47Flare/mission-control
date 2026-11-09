"""G61 Nexus wiring for Forge's desired plugin state store."""
import unittest
from types import SimpleNamespace

from flask import Blueprint

from core import CORE_API_VERSION, create_core_app
from core.dashboard import create_modular_dashboard_app
from core.contracts import (AuthorizationDecision, CoreServices, Identity,
                            PluginManifest)
from core.plugins import PluginSource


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
        self.applied = []
        self.results = []

    def snapshot(self, catalog_ids, default_enabled=()):
        self.catalog_ids = tuple(catalog_ids)
        self.default_enabled = set(default_enabled)
        return SimpleNamespace(revision=3, desired={"example": self.desired})

    def record_applied_snapshot(self, snapshot, actual_manager_states, composition_id):
        self.applied.append((snapshot, dict(actual_manager_states), composition_id))
        result = not self.stale
        self.results.append(result)
        return result


def _services():
    host = _Host()
    return CoreServices(identity=host, authorization=host, audit=host)


def _source():
    return PluginSource(
        PluginManifest("example", "1.0.0", "g61_example:create_plugin",
                       api_min=CORE_API_VERSION, api_max=CORE_API_VERSION),
        _Plugin,
    )


class G61PluginStateCompositionTests(unittest.TestCase):
    def _compose(self, store):
        return create_core_app(
            secret_key="synthetic-g61-session-signing-key",
            services=_services(), sources=(_source(),), trusted_plugins={"example"},
            enabled_plugins={"example"}, plugin_state_store=store)

    def test_desired_enabled_plugin_is_effectively_mounted_and_acknowledged(self):
        store = _Store(True)
        app = self._compose(store)
        self.assertEqual(app.test_client().get("/g61-example").status_code, 200)
        self.assertEqual(store.applied[0][1], {"example": "enabled"})
        self.assertEqual(store.catalog_ids, ("example",))
        self.assertTrue(store.applied[0][2])

    def test_desired_disabled_plugin_is_effectively_absent_and_acknowledged(self):
        store = _Store(False)
        app = self._compose(store)
        self.assertEqual(app.test_client().get("/g61-example").status_code, 404)
        self.assertEqual(store.applied[0][1], {"example": "disabled"})

    def test_stale_snapshot_cas_does_not_claim_applied(self):
        store = _Store(True, stale=True)
        app = self._compose(store)
        self.assertEqual(app.test_client().get("/g61-example").status_code, 200)
        self.assertEqual(len(store.applied), 1)
        self.assertEqual(store.results, [False])

    def test_modular_dashboard_passes_store_opt_in_through_composition(self):
        store = _Store(False)
        app = create_modular_dashboard_app(
            secret_key="synthetic-g61-session-signing-key",
            services=_services(), plugin_state_store=store)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertTrue(store.catalog_ids)
        self.assertEqual(len(store.applied), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
