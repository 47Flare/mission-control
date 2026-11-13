"""Disposable integration check for the Atlas settings routes and Maily adapter."""
import json
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from flask import Blueprint, Flask, jsonify, request
from jinja2 import DictLoader

repo = Path(__file__).resolve().parents[2]
core_root = Path(os.environ.get(
    "MAILY_CORE_CONTRACT_ROOT",
    str(repo / "devdata" / "core-settings-contract-check"),
)).expanduser()
if not core_root.is_dir():
    raise RuntimeError("Set MAILY_CORE_CONTRACT_ROOT to the Atlas settings-contract checkout")
sys.path.insert(0, str(repo))
sys.path.insert(0, str(core_root))

from core import plugin_admin
from core.phase_b_routes import _catalog as package_catalog
from core.plugin_configuration import SQLitePluginConfigurationStore
from core.plugin_registry import manifest_from_mapping
from maily.adapters.stalwart import StalwartAdapter
from maily.plugin import _CoreConfigurationAdapter


manifest_data = json.loads((repo / "maily" / "plugin-manifest.json").read_text(encoding="utf-8"))
manifest = manifest_from_mapping(manifest_data)
fields = manifest.configuration_schema


class CSRF:
    token_value = "f" * 64

    def token(self):
        return self.token_value

    def validate_current_request(self):
        return request.form.get("csrf") == self.token_value


class Identity:
    subject_id = "synthetic-superadmin"


with tempfile.TemporaryDirectory(prefix="maily-core-settings-") as temp:
    root = Path(temp)
    store = SQLitePluginConfigurationStore(root / "plugin-config.sqlite3", root / "plugin-config.key")
    store.initialize_schema(create_key=True)
    manager = SimpleNamespace(
        sources={"maily": SimpleNamespace(manifest=manifest)},
        states={"maily": "enabled"},
        services=SimpleNamespace(audit=SimpleNamespace(emit=lambda *_args, **_kwargs: None)),
    )
    package_capabilities, package_features, _plugins = package_catalog(manager)
    assert "email-domain-catalogue" in package_features
    assert "mailbox-catalogue" in package_features
    assert "email-domain-deletion" not in package_features
    assert "mailing-list-management" not in package_features
    assert "settings:infrastructure-manage" in package_capabilities
    app = Flask("maily_core_settings_http_check")
    app.secret_key = b"synthetic-core-settings-check-secret-key"
    app.extensions["47flare.plugin_manager"] = manager
    app.extensions["47flare.plugin_configuration.store"] = store
    app.extensions["47flare.csrf"] = CSRF()
    app.extensions["maily.core"] = SimpleNamespace(configuration=None)
    app.jinja_loader = DictLoader({
        # Exercise the Core route data contract without copying a Core template.
        "plugin_settings.html": "{{ values['maily.stalwart.api_url'] }}|"
            "{{ secret_set|length }}|{{ csrf }}|{{ 'saved' if saved else '' }}"
    })

    blueprint = Blueprint("maily_settings_contract_check", __name__)
    plugin_admin._register_configuration_views(blueprint)
    app.register_blueprint(blueprint, url_prefix="/dashboard/admin")

    @app.get("/probe")
    def probe():
        adapter = StalwartAdapter()
        return jsonify(endpoint=adapter.base_url, credential_available=bool(adapter.api_key))

    with patch.object(plugin_admin, "_require_superadmin", return_value=Identity()):
        client = app.test_client()
        denied = client.post("/dashboard/admin/plugins/maily/settings", data={})
        assert denied.status_code == 400, denied.status_code
        response = client.post("/dashboard/admin/plugins/maily/settings", data={
            "csrf": CSRF.token_value,
            "maily.stalwart.api_url": "https://mx.47flare.com",
            "maily.stalwart.api_key": "synthetic-only-fixture-secret",
            "maily.mail.connection_test_enabled": "false",
        })
        assert response.status_code == 303, response.status_code
        page = client.get("/dashboard/admin/plugins/maily/settings?saved=1")
        assert page.status_code == 200, page.status_code
        assert b"synthetic-only-fixture-secret" not in page.data
        assert b"https://mx.47flare.com|1|" in page.data

    scoped = store.for_plugin("maily", fields)
    app.extensions["maily.core"] = SimpleNamespace(
        configuration=_CoreConfigurationAdapter({}, None, scoped))
    result = app.test_client().get("/probe")
    assert result.status_code == 200, result.status_code
    assert result.json == {
        "endpoint": "https://mx.47flare.com", "credential_available": True,
    }, result.json

print("Atlas Core settings GET/POST, CSRF, encrypted secret persistence and Maily adapter read passed")
