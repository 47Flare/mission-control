"""G54 checks that the Core shell consumes a host read-model port."""
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest

from flask import Flask
from werkzeug.exceptions import ServiceUnavailable

from core.dashboard_shell import _dashboard_data


class _ReadModel:
    def __init__(self):
        self.calls = []

    def read(self, identity):
        self.calls.append(identity)
        return SimpleNamespace(
            tools=[], client_links=[], client_context=None,
            ticket_access=False, ticket_manage=False, unread=0,
            context_count=0, admin=identity.role == "superadmin",
        )


class G54DashboardReadModelBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.reader = _ReadModel()
        self.app.extensions["47flare.dashboard.read_model"] = self.reader

    def test_shell_reads_the_injected_model_on_each_request(self):
        admin = SimpleNamespace(role="superadmin")
        with self.app.test_request_context("/"):
            first = _dashboard_data(admin)
            second = _dashboard_data(admin)
        self.assertEqual(len(self.reader.calls), 2)
        self.assertEqual(self.reader.calls, [admin, admin])
        self.assertTrue(first["admin"])
        self.assertEqual(first, second)

    def test_missing_read_model_fails_closed(self):
        self.app.extensions.pop("47flare.dashboard.read_model")
        with self.app.test_request_context("/"):
            with self.assertRaises(ServiceUnavailable):
                _dashboard_data(SimpleNamespace(role="superadmin"))

    def test_model_cannot_change_the_core_identity_role(self):
        class MismatchedReadModel(_ReadModel):
            def read(self, identity):
                return SimpleNamespace(
                    tools=[], client_links=[], client_context=None,
                    ticket_access=False, ticket_manage=False, unread=0,
                    context_count=0, admin=True,
                )

        self.app.extensions["47flare.dashboard.read_model"] = MismatchedReadModel()
        with self.app.test_request_context("/"):
            with self.assertRaisesRegex(
                    RuntimeError, "role does not match Core identity"):
                _dashboard_data(SimpleNamespace(role="client"))

    def test_core_shell_has_no_legacy_data_module_imports(self):
        source = Path(__file__).resolve().parents[1] / "core" / "dashboard_shell.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertFalse({"clients", "support", "tool_catalog"} & imported)


if __name__ == "__main__":
    unittest.main(verbosity=2)
