"""Structural comparison reports differences without asserting false parity."""
import unittest

from flask import Blueprint, Flask

from core.composition_parity import compare_compositions, snapshot_composition
from core.contracts import (AuthorizationDecision, Identity, PluginManifest)
from core.csrf import SessionCSRF
from core.plugins import PluginManager, PluginSource


class _Services:
    def __init__(self):
        self.identity = self
        self.authorization = self
        self.audit = self
        self.delegation = self
        self.client_context = None
        self.hosting_context = None

    def current_identity(self):
        return Identity("synthetic-admin", "synthetic-account", "superadmin")

    def authorize(self, _request):
        return AuthorizationDecision(True)

    def emit(self, *_args):
        return None


class _Plugin:
    def register(self, context):
        blueprint = Blueprint("g45_parity", __name__)
        blueprint.add_url_rule("/sample", "view", lambda: "ok", methods=["GET"])
        blueprint.add_url_rule("/sample", "mutate", lambda: "ok", methods=["POST"])
        context.add_blueprint(blueprint, policies={
            "view": {"GET": "sample:view"},
            "mutate": {"POST": "sample:manage"},
        })

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


class CompositionParityTests(unittest.TestCase):
    def make_app(self, *, enabled=(), include_source=True):
        app = Flask("g45-composition-parity")
        app.secret_key = "synthetic-g45-composition-key-at-least-32-bytes"
        app.add_url_rule("/core/health", "core_health", lambda: "ok")
        source = PluginSource(
            PluginManifest(name="sample", version="1.0.0",
                           entrypoint="synthetic.sample:create_plugin",
                           api_min="1.1.0", api_max="1.1.0"),
            loader=_Plugin,
        )
        manager = PluginManager(app, _Services(), trusted_plugins={"sample"},
                                csrf_protector=SessionCSRF())
        manager.discover([source] if include_source else [])
        manager.activate(enabled)
        app.extensions["47flare.plugin_manager"] = manager
        return app

    def test_diff_reports_routes_methods_policies_modules_and_navigation(self):
        legacy_like = self.make_app(enabled=())
        modular_like = self.make_app(enabled={"sample"})
        left = snapshot_composition(legacy_like, navigation={"admin": ["/dashboard/legacy"]})
        right = snapshot_composition(modular_like, navigation={"admin": ["/dashboard/sample"]})

        diff = compare_compositions(left, right)
        route = next(item for item in diff["routes_and_methods"]
                     if item["path"] == "/sample" and item["method"] == "GET")
        self.assertEqual(route["left_endpoints"], [])
        self.assertEqual(route["right_endpoints"], ["g45_parity.view"])
        self.assertIn("sample", {item["name"] for item in diff["modules_and_dependencies"]})
        self.assertEqual(diff["navigation"]["admin"]["left_only"], ["/dashboard/legacy"])
        self.assertEqual(diff["navigation"]["admin"]["right_only"], ["/dashboard/sample"])
        self.assertTrue(any(item["path"] == "/sample"
                            for item in diff["policies"]))
        self.assertEqual(diff["csrf_gaps"]["right"], [])
        self.assertFalse(diff["equal"])

    def test_diff_preserves_duplicate_path_method_endpoints(self):
        left = {"routes": [
            {"path": "/shared", "endpoint": "first", "methods": ["GET"]},
            {"path": "/shared", "endpoint": "second", "methods": ["GET"]},
        ]}
        right = {"routes": [
            {"path": "/shared", "endpoint": "first", "methods": ["GET"]},
        ]}
        difference = compare_compositions(left, right)["routes_and_methods"]
        self.assertEqual(difference, [{
            "path": "/shared", "method": "GET",
            "left_endpoints": ["first", "second"],
            "right_endpoints": ["first"],
        }])

    def test_snapshot_marks_discovered_disabled_separately_from_absence(self):
        app = self.make_app(enabled=())
        snapshot = snapshot_composition(app)
        module = next(item for item in snapshot["modules"] if item["name"] == "sample")
        self.assertTrue(module["source_discovered"])
        self.assertEqual(module["state"], "disabled")
        self.assertEqual(module["diagnostic"], "disabled_by_configuration")
        self.assertFalse(module["active"])
        self.assertFalse(any(route["path"] == "/sample" for route in snapshot["routes"]))

    def test_snapshot_marks_missing_plugin_without_source_separately(self):
        absent = self.make_app(enabled={"sample"}, include_source=False)
        snapshot = snapshot_composition(absent)
        module = next(item for item in snapshot["modules"] if item["name"] == "sample")
        self.assertFalse(module["source_discovered"])
        self.assertEqual(module["state"], "missing")
        self.assertEqual(module["diagnostic"], "plugin_not_found")
        self.assertFalse(module["active"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
