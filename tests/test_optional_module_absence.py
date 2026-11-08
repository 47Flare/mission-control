"""Synthetic checks that Core routes do not import absent optional packages."""
import builtins
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from flask import Flask


class OptionalModuleAbsenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import test_panel as fixture
        cls.fixture = fixture

    def test_core_client_authority_does_not_import_database_or_email_handlers(self):
        import clients

        with tempfile.TemporaryDirectory(prefix="core-module-absence-") as root:
            app = Flask("synthetic-core-without-module-handlers")
            app.config["CLIENTS_DB"] = str(Path(root) / "clients.sqlite")
            with app.app_context():
                clients.initialise()

            real_import = builtins.__import__

            def deny_optional(name, *args, **kwargs):
                if name in {"databases", "email_manager"}:
                    raise AssertionError(f"Core imported optional handler {name}")
                return real_import(name, *args, **kwargs)

            with app.app_context(), patch("builtins.__import__", side_effect=deny_optional):
                self.assertFalse(clients.client_module_has_resources("synthetic-client", "databases"))
                self.assertFalse(clients.client_module_has_resources("synthetic-client", "email"))

    def test_host_provides_resource_check_as_a_scoped_capability(self):
        app = self.fixture.app
        resolver = app.extensions.get("47flare.client_module_resource_check")
        self.assertTrue(callable(resolver))
        self.assertFalse(resolver("synthetic-unknown-client", "unsupported"))


if __name__ == "__main__":
    unittest.main()
