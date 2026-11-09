"""Optional plugin failures must not make the host import plugin code."""
import builtins
from pathlib import Path
import unittest
from unittest.mock import patch

from flask import Flask

from core.dashboard_shell import install_modular_dashboard_shell


class DashboardShellOptionalPluginTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.app = Flask(__name__, template_folder=str(root / "templates"))
        self.app.config.update(TESTING=True, FLAREBO_LAB="1")

    def test_shell_install_does_not_import_maily_when_absent_or_disabled(self):
        original_import = builtins.__import__

        def forbid_maily(name, *args, **kwargs):
            if name == "maily" or name.startswith("maily."):
                raise AssertionError("host shell imported optional Maily code")
            return original_import(name, *args, **kwargs)

        # No plugin manager models absent Maily; a disabled state models an
        # installed distribution which the Core manager intentionally skipped.
        for state in (None, "disabled"):
            with self.subTest(maily_state=state):
                app = Flask(__name__, template_folder=str(
                    Path(__file__).resolve().parents[1] / "templates"))
                app.config.update(TESTING=True, FLAREBO_LAB="1")
                if state is not None:
                    app.extensions["47flare.plugin_manager"] = type(
                        "Manager", (), {"states": {"maily": state}})()
                with patch("builtins.__import__", side_effect=forbid_maily):
                    install_modular_dashboard_shell(app)

    def test_synthetic_host_unavailable_exception_returns_lab_503(self):
        install_modular_dashboard_shell(self.app)
        SyntheticMailyHostUnavailable = type(
            "MailyHostUnavailable", (RuntimeError,),
            {"__module__": "maily.core_adapter"})

        @self.app.get("/synthetic-maily-unavailable")
        def unavailable():
            raise SyntheticMailyHostUnavailable("synthetic unavailable")

        response = self.app.test_client().get("/synthetic-maily-unavailable")
        self.assertEqual(response.status_code, 503)
        self.assertIn("Interface indisponível", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
