"""Run in a disposable venv after installing the Backup Manager wheel.

The Core imports are from the modular Core checkout; plugin import is resolved
from the installed wheel by Core's real verified distribution loader.
"""
import os
import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from jinja2 import ChoiceLoader, DictLoader

ROOT = Path(__file__).resolve().parents[1]
CORE_ROOT = Path(os.environ.get("MC_MODULAR_CORE_ROOT", Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(CORE_ROOT))

from core.app import create_core_app
from core.contracts import AuthorizationDecision, CoreServices, Identity
from core.plugin_sources import PluginDistributionSpec, core_plugin_sources
from core.standalone import _load_plugin_catalog


class _Host:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.permissions = []

    def current_identity(self):
        return Identity("backup-sdk-user", "synthetic-account", "client")

    def authorize(self, request):
        self.permissions.append(request.permission)
        return AuthorizationDecision(self.allowed)

    def emit(self, *_args, **_kwargs):
        return None


def plugin_spec():
    return PluginDistributionSpec(
        name="backup-manager",
        distribution_name="47flare-backup-manager-plugin",
        entry_point_name="backup-manager",
        entry_point_value="backup_manager:create_plugin",
        module_name="backup_manager",
        manifest_path="backup_manager/manifest.json",
        resource_read_types=("server", "hosting", "site", "database"),
        resource_read_relations=(
            "servers-manager.server.hosts_hosting",
            "servers-manager.hosting.contains_site",
            "servers-manager.site.uses_database",
        ),
    )


def installed_source():
    spec = plugin_spec()
    sources = core_plugin_sources(additional_plugin_specs=(spec,))
    source = next(source for source in sources if source.manifest.name == "backup-manager")
    # Explicit synthetic host approval; manifest declaration alone must not expose actions.
    return replace(source, approved_assistant_actions=(
        "sites.list", "archives.list", "archives.create"))


def clear_importer():
    from core.plugin_distributions import _VERIFIED_IMPORTERS, _VERIFIED_IMPORTERS_LOCK
    with _VERIFIED_IMPORTERS_LOCK:
        importer = _VERIFIED_IMPORTERS.pop("backup_manager", None)
        if importer in sys.meta_path:
            sys.meta_path.remove(importer)
        for name, module in tuple(sys.modules.items()):
            if ((name == "backup_manager" or name.startswith("backup_manager."))
                    and getattr(getattr(module, "__spec__", None), "loader", None) is importer):
                sys.modules.pop(name, None)


def make_app(*, source=None, enabled=(), allowed=True):
    host = _Host(allowed)
    services = CoreServices(identity=host, authorization=host, audit=host)
    app = create_core_app(
        secret_key="synthetic-backup-manager-key-at-least-32-bytes",
        services=services, sources=() if source is None else (source,),
        enabled_plugins=enabled, trusted_plugins={"backup-manager"})
    app.jinja_loader = ChoiceLoader([app.jinja_loader, DictLoader({
        "client_base.html": "<html><body>{% block content %}{% endblock %}</body></html>"
    })])
    return app


class InstalledBackupManagerTests(unittest.TestCase):
    def setUp(self):
        clear_importer()

    def tearDown(self):
        clear_importer()

    def test_core_without_distribution_remains_healthy(self):
        app = make_app()
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertNotIn("backup-manager", app.extensions["47flare.plugin_manager"].states)

    def test_current_standalone_catalog_parser_approves_only_required_registry_scopes(self):
        entry = {
            "name": "backup-manager",
            "distribution_name": "47flare-backup-manager-plugin",
            "entry_point_name": "backup-manager",
            "entry_point_value": "backup_manager:create_plugin",
            "module_name": "backup_manager",
            "manifest_path": "backup_manager/manifest.json",
            "port_keys": [],
            "initialize_on_startup": True,
            "resource_read_types": ["server", "hosting", "site", "database"],
            "resource_read_relations": [
                "servers-manager.server.hosts_hosting",
                "servers-manager.hosting.contains_site",
                "servers-manager.site.uses_database",
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "plugins.json").write_text(
                json.dumps({"format": 1, "plugins": [entry]}), encoding="utf-8")
            specs = _load_plugin_catalog(Path(directory))
        self.assertEqual(len(specs), 1)
        self.assertEqual(specs[0].resource_read_types, tuple(entry["resource_read_types"]))
        self.assertEqual(specs[0].resource_read_relations,
                         tuple(entry["resource_read_relations"]))
        source = next(item for item in core_plugin_sources(additional_plugin_specs=specs)
                      if item.manifest.name == "backup-manager")
        self.assertEqual(source.manifest.version, "1.4.0")

    def test_installed_but_disabled_has_no_route_or_import(self):
        source = installed_source()
        app = make_app(source=source)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["backup-manager"], "disabled")
        self.assertEqual(app.test_client().get("/dashboard/client/backups").status_code, 404)

    def test_real_loader_registers_routes_and_missing_ports_fail_closed(self):
        app = make_app(source=installed_source(), enabled={"backup-manager"})
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["backup-manager"], "enabled")
        self.assertIn("backup:view", [menu["permission"] for menu in manager.menus])
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertEqual(app.test_client().get("/dashboard/client/backups").status_code, 403)
        self.assertEqual(app.test_client().post("/dashboard/client/backups/all").status_code, 400)
        self.assertIn("backup:view", manager.services.identity.permissions)
        self.assertEqual(set(manager.assistant_action_handlers), {
            "backup-manager.sites.list", "backup-manager.archives.list",
            "backup-manager.archives.create"})

    def test_manifest_actions_are_not_exposed_without_host_allowlist(self):
        source = next(item for item in core_plugin_sources(
            additional_plugin_specs=(plugin_spec(),))
            if item.manifest.name == "backup-manager")
        self.assertEqual(source.approved_assistant_actions, ())
        app = make_app(source=source, enabled={"backup-manager"})
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.assistant_action_handlers, {})

    def test_core_denial_is_enforced_by_real_route_policy(self):
        app = make_app(source=installed_source(), enabled={"backup-manager"}, allowed=False)
        self.assertEqual(app.test_client().get("/dashboard/client/backups").status_code, 403)

    def test_incompatible_manifest_is_rejected_before_loading(self):
        from dataclasses import replace
        source = installed_source()
        incompatible = replace(source,
            manifest=replace(source.manifest, api_min="9.0.0", api_max="9.0.0"),
            loader=lambda: (_ for _ in ()).throw(AssertionError("incompatible source loaded")))
        app = make_app(source=incompatible, enabled={"backup-manager"})
        self.assertEqual(app.extensions["47flare.plugin_manager"].states["backup-manager"],
                         "incompatible")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
