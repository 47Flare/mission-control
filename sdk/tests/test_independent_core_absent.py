"""Run after uninstalling the independent demo wheel from the proof venv."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity


class _Host:
    def current_identity(self):
        return Identity("synthetic-sdk-user", "synthetic-sdk-account", "client")

    def authorize(self, _request):
        return AuthorizationDecision(False)

    def emit(self, *_args, **_kwargs):
        return None


class CoreWithoutIndependentPluginTests(unittest.TestCase):
    def test_core_stays_healthy_after_physical_removal(self):
        host = _Host()
        app = create_core_app(
            secret_key="synthetic-independent-sdk-key-at-least-32-bytes",
            services=CoreServices(identity=host, authorization=host, audit=host),
        )
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertEqual(app.test_client().get("/independent-demo").status_code, 404)
        self.assertNotIn("flare_independent_plugin", sys.modules)


if __name__ == "__main__":
    unittest.main(verbosity=2)
