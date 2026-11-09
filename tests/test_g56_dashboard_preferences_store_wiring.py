"""Composition-root wiring for the injectable Dashboard preference store."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from flask import Flask


class G56DashboardPreferencesStoreWiringTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.read_model = SimpleNamespace(read=lambda _identity: None)
        self.store = object()

    def test_host_injects_store_into_transitional_port(self):
        from core.dashboard import _install_dashboard_shell

        port = SimpleNamespace(read=lambda *_: None, update=lambda *_: None)
        with patch(
                "core.legacy_modules.dashboard_preferences.LegacyDashboardPreferences",
                return_value=port) as adapter:
            _install_dashboard_shell(
                self.app, dashboard_read_model=self.read_model,
                dashboard_preferences_store=self.store)

        adapter.assert_called_once_with(store=self.store)
        self.assertIs(self.app.extensions["47flare.dashboard.preferences"], port)

    def test_host_rejects_ambiguous_port_and_store_before_installation(self):
        from core.dashboard import _install_dashboard_shell

        port = SimpleNamespace(read=lambda *_: None, update=lambda *_: None)
        with self.assertRaisesRegex(ValueError, "port or store"):
            _install_dashboard_shell(
                self.app, dashboard_read_model=self.read_model,
                dashboard_preferences_port=port,
                dashboard_preferences_store=self.store)
        self.assertNotIn("47flare.dashboard.preferences", self.app.extensions)

    def test_lab_factory_forwards_explicit_store_to_host_composition(self):
        import inspect
        from core.dashboard_lab import create_modular_dashboard_lab_app

        self.assertIn(
            "dashboard_preferences_store",
            inspect.signature(create_modular_dashboard_lab_app).parameters)

    def test_default_host_uses_lazy_core_factory_without_opening_database(self):
        import ast
        from pathlib import Path
        from core.dashboard import _install_dashboard_shell
        from core.legacy_modules.dashboard_preferences_store import (
            flask_clients_connection_factory,
        )

        with patch("sqlite3.connect", side_effect=AssertionError("opened eagerly")) as connect:
            _install_dashboard_shell(self.app, dashboard_read_model=self.read_model)

        connect.assert_not_called()
        preferences = self.app.extensions["47flare.dashboard.preferences"]
        self.assertIs(preferences.store._connection_factory,
                      flask_clients_connection_factory)
        source = Path(__file__).resolve().parents[1] / "core" / "dashboard.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        imports = {node.module for node in ast.walk(tree)
                   if isinstance(node, ast.ImportFrom) and node.module}
        imports.update(item.name for node in ast.walk(tree)
                       if isinstance(node, ast.Import) for item in node.names)
        self.assertNotIn("clients", imports)


if __name__ == "__main__":
    unittest.main(verbosity=2)
