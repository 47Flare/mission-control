import unittest
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask

from core.dashboard_shell import (
    _authorized_dashboard_tools,
    _dashboard_preferences,
    _dashboard_navigation_visible,
    _hidden_dashboard_plugin_navigation,
    _visible_dashboard_plugin_menus,
)


class DashboardPluginVisibilityTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        reference_manifest = SimpleNamespace(navigation=(
            {"key": "reference.status", "path": "/reference/status"},))
        other_manifest = SimpleNamespace(navigation=(
            {"key": "ticker.home", "path": "/dashboard/ticker"},))
        self.manager = SimpleNamespace(
            sources={
                "core2-reference": SimpleNamespace(manifest=reference_manifest),
                "ticker": SimpleNamespace(manifest=other_manifest),
            },
            _route_policies={},
            menus=[
                {"key": "reference.status", "endpoint": "reference.status"},
                {"key": "ticker.home", "endpoint": "ticker.home"},
            ],
        )

    def test_reference_metadata_hides_all_dashboard_surfaces_but_not_other_plugins(self):
        keys, paths = _hidden_dashboard_plugin_navigation(self.manager)
        self.assertEqual(keys, {"reference.status"})
        self.assertEqual(paths, {"/reference/status"})

        # Both roles receive the same host-owned presentation filter. The Core
        # authorization decision remains a separate check for each route.
        for role in ("superadmin", "client"):
            with self.subTest(role=role), patch(
                    "core.dashboard_shell._tool_route_authorized", return_value=True):
                tools = _authorized_dashboard_tools(self.app, self.manager,
                    SimpleNamespace(role=role), [
                        {"path": "/reference/status", "name": ("Reference status", "Reference status")},
                        {"path": "/dashboard/ticker", "name": ("Ticker", "Ticker")},
                    ])
            self.assertEqual([item["path"] for item in tools], ["/dashboard/ticker"])
            self.assertFalse(_dashboard_navigation_visible(
                self.manager, key="reference.status"))
            self.assertTrue(_dashboard_navigation_visible(
                self.manager, key="ticker.home", path="/dashboard/ticker"))
            self.assertEqual([item["key"] for item in
                              _visible_dashboard_plugin_menus(self.manager)],
                             ["ticker.home"])

    def test_direct_plugin_route_is_not_removed_or_reauthorized_by_visibility_filter(self):
        self.app.add_url_rule("/reference/status", "reference.status",
                              lambda: "still mounted")
        self.assertEqual(self.app.test_client().get("/reference/status").status_code, 200)
        self.assertFalse(_dashboard_navigation_visible(
            self.manager, path="/reference/status"))
        self.assertIn("core2-reference", self.manager.sources)
        self.assertIn("reference.status", {item["key"] for item in self.manager.menus})

    def test_hidden_tool_is_removed_from_saved_quick_actions(self):
        self.app.extensions["47flare.dashboard.preferences"] = SimpleNamespace(
            read=lambda _identity, _tools: SimpleNamespace(
                enabled=True,
                pinned_paths=("/reference/status", "/dashboard/ticker")))
        with patch("core.dashboard_shell._tool_route_authorized", return_value=True):
            visible_tools = _authorized_dashboard_tools(self.app, self.manager,
                SimpleNamespace(role="client"), [
                {"path": "/reference/status"},
                {"path": "/dashboard/ticker"},
            ])
        with self.app.app_context():
            snapshot = _dashboard_preferences(SimpleNamespace(role="client"),
                                              visible_tools)
        self.assertEqual(snapshot["pinned_paths"], ["/dashboard/ticker"])


if __name__ == "__main__":
    unittest.main()
