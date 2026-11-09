"""Run after uninstalling 47flare-example-plugin from the disposable venv."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity


class _Host:
    def current_identity(self):
        return Identity("synthetic-user", "synthetic-account", "client")

    def authorize(self, _request):
        return AuthorizationDecision(False)

    def emit(self, *_args, **_kwargs):
        return None


class CoreWithoutExampleTests(unittest.TestCase):
    def test_core_remains_healthy_after_example_distribution_removal(self):
        host = _Host()
        app = create_core_app(
            secret_key="synthetic-g60-example-key-at-least-32-bytes",
            services=CoreServices(identity=host, authorization=host, audit=host),
        )
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertEqual(app.test_client().get("/example").status_code, 404)
        self.assertNotIn("flare_example_plugin", sys.modules)


if __name__ == "__main__":
    unittest.main(verbosity=2)
