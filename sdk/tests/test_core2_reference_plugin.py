"""Exercise the permissionless, packaged Core 2 reference plugin in isolation."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = ROOT / "sdk" / "examples" / "47flare_core2_reference_plugin"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(PACKAGE_ROOT))

from flare_core2_reference import create_plugin
from core import create_core_app
from core.contracts import (AuthorizationDecision, CoreServices, Identity)
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource


class _Host:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.permissions = []

    def current_identity(self):
        return Identity("synthetic-reference-user", "synthetic-reference-account", "client")

    def authorize(self, request):
        self.permissions.append(request.permission)
        return AuthorizationDecision(self.allowed)

    def emit(self, *_args, **_kwargs):
        return None


def _source():
    manifest_data = json.loads(
        (PACKAGE_ROOT / "flare_core2_reference" / "manifest.json").read_text(encoding="utf-8"))
    return PluginSource(manifest_from_mapping(manifest_data), create_plugin)


def _app(*, enabled, allowed=True):
    host = _Host(allowed)
    services = CoreServices(identity=host, authorization=host, audit=host)
    app = create_core_app(
        secret_key="synthetic-reference-key-for-tests-only-32-bytes",
        services=services,
        sources=(_source(),),
        trusted_plugins={"core2-reference"},
        enabled_plugins=set(enabled),
    )
    return app, host


class Core2ReferencePluginTests(unittest.TestCase):
    def test_permissionless_reference_is_mounted_and_core_authorizes_it(self):
        app, host = _app(enabled={"core2-reference"})
        response = app.test_client().get("/reference/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "plugin": "core2-reference", "status": "ok"})
        self.assertEqual(host.permissions, ["core:authenticated"])
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.sources["core2-reference"].manifest.permissions, ())
        self.assertEqual(manager.menus[0]["key"], "reference.status")

    def test_core_denial_and_disabled_recomposition_remove_the_endpoint(self):
        denied, _host = _app(enabled={"core2-reference"}, allowed=False)
        self.assertEqual(denied.test_client().get("/reference/status").status_code, 403)
        inactive, _host = _app(enabled=set())
        self.assertEqual(inactive.test_client().get("/reference/status").status_code, 404)
        self.assertEqual(inactive.test_client().get("/core/health").status_code, 200)

    def test_plugin_factory_failure_does_not_remove_core_health(self):
        from core.plugins import PluginSource
        host = _Host()
        services = CoreServices(identity=host, authorization=host, audit=host)
        manifest = _source().manifest
        failing = PluginSource(manifest, lambda: (_ for _ in ()).throw(RuntimeError("synthetic")))
        app = create_core_app(
            secret_key="synthetic-reference-key-for-tests-only-32-bytes",
            services=services,
            sources=(failing,),
            trusted_plugins={"core2-reference"},
            enabled_plugins={"core2-reference"},
        )
        client = app.test_client()
        self.assertEqual(client.get("/reference/status").status_code, 404)
        self.assertEqual(client.get("/core/health").status_code, 200)
        self.assertEqual(app.extensions["47flare.plugin_manager"].states["core2-reference"],
                         "failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
