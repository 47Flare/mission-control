"""End-to-end composition checks for the four real Core plugin packages."""
from types import SimpleNamespace
import unittest

from core import create_core_app
from core.contracts import (AuthorizationDecision, CoreConfig, CoreServices,
                            Identity, HostingContext)
from core.plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources


class _Host:
    allowed = True

    def current_identity(self):
        return Identity("synthetic-admin", "synthetic-account", "superadmin")

    def authorize(self, _request):
        return AuthorizationDecision(self.allowed)

    def emit(self, *_args, **_kwargs):
        return None


class _Repository:
    def initialize_plugin(self, _plugin):
        return None

    def transaction(self):
        raise AssertionError("synthetic routes only; no repository access expected")

    def resolve_active_mailbox(self, *_args):
        return None


def _maily_ports():
    no_op = lambda *_args, **_kwargs: None
    truth = lambda *_args, **_kwargs: True
    return SimpleNamespace(
        identity=SimpleNamespace(current_user=no_op, current_account_context=no_op,
                                 current_client=no_op, is_superadmin=truth,
                                 admin_subject=lambda: "synthetic-admin", value=no_op,
                                 csrf_token=lambda: "synthetic-csrf"),
        authorization=SimpleNamespace(require_superadmin=no_op, require_module=no_op,
                                      has_current_permission=truth, authorize_user=truth,
                                      require_csrf=no_op, authorize_mailbox=truth),
        clients=SimpleNamespace(current_client=no_op, active_clients=lambda: [],
                                is_active=truth, is_active_account=truth),
        hosting=SimpleNamespace(explicit_email_domains=lambda *_: [],
                                email_domain_assigned=truth, domain_email_authorized=truth),
        audit=SimpleNamespace(record=no_op),
        configuration=SimpleNamespace(get=lambda *_args: None, get_secret=lambda *_args: None),
        repository=_Repository(),
    )


def _services(*, filer_adapter=None, maily=False, sql_catalog=None,
              sql_synthetic_factory=None):
    host = _Host()
    ports = {}
    if filer_adapter is not None:
        ports["filer"] = {"read_adapter": filer_adapter, "protocol_version": 2}
    if maily:
        ports["maily"] = _maily_ports()
    if sql_catalog is not None:
        ports["sql-eler"] = {"catalog_resolver": sql_catalog,
                              "synthetic_factory": sql_synthetic_factory}
    return CoreServices(
        identity=host,
        authorization=host,
        audit=host,
        hosting_context=lambda hosting_id: HostingContext(hosting_id, "synthetic-account"),
        plugin_ports=ports,
    )


class CorePluginCatalogTests(unittest.TestCase):
    def make_app(self, enabled, *, services=None, sources=None, config=None):
        sources = core_plugin_sources() if sources is None else sources
        return create_core_app(
            secret_key="synthetic-core-key-at-least-32-bytes",
            services=services or _services(),
            sources=sources,
            trusted_plugins=TRUSTED_CORE_PLUGINS,
            enabled_plugins=enabled,
            config=config,
        )

    def test_catalog_has_four_canonical_lazy_sources(self):
        sources = core_plugin_sources()
        self.assertEqual({source.manifest.name for source in sources},
                         {"filer", "maily", "sql-eler", "ticker"})
        self.assertEqual(TRUSTED_CORE_PLUGINS,
                         frozenset({"filer", "maily", "sql-eler", "ticker"}))
        # Discovery with no activation must never invoke a package importer.
        from unittest.mock import patch
        with patch("core.plugins.importlib.import_module",
                   side_effect=AssertionError("discovery imported plugin code")):
            app = self.make_app(())
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(set(manager.states.values()), {"disabled"})

    def test_each_real_plugin_activates_alone_and_can_be_omitted(self):
        config = {
            "filer": _services(),
            "maily": _services(maily=True),
            "sql-eler": _services(),
            "ticker": _services(),
        }
        for plugin_name in ("filer", "maily", "sql-eler", "ticker"):
            with self.subTest(plugin=plugin_name):
                app = self.make_app({plugin_name}, services=config[plugin_name])
                manager = app.extensions["47flare.plugin_manager"]
                self.assertEqual(manager.states[plugin_name], "enabled")
                self.assertEqual(set(manager._instances), {plugin_name})
                omitted = self.make_app(set(TRUSTED_CORE_PLUGINS) - {plugin_name})
                self.assertNotIn(plugin_name, omitted.extensions["47flare.plugin_manager"]._instances)

    def test_one_plugin_manifest_can_be_updated_without_replacing_peer_sources(self):
        from dataclasses import replace
        sources = core_plugin_sources()
        updated = tuple(
            replace(source, manifest=replace(source.manifest, version="1.0.1"))
            if source.manifest.name == "ticker" else source for source in sources
        )
        app = self.make_app({"ticker"}, sources=updated)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["ticker"], "enabled")
        self.assertEqual(manager.sources["ticker"].manifest.version, "1.0.1")
        self.assertEqual(set(manager.sources), set(TRUSTED_CORE_PLUGINS))

    def test_all_four_real_packages_compose_together_and_disabled_is_clean(self):
        app = self.make_app(TRUSTED_CORE_PLUGINS, services=_services(maily=True))
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(set(manager._instances), set(TRUSTED_CORE_PLUGINS))
        self.assertEqual(set(manager.states.values()), {"enabled"})
        stopped = self.make_app(())
        self.assertEqual(stopped.extensions["47flare.plugin_manager"]._instances, {})
        self.assertEqual(len(list(stopped.url_map.iter_rules())), 2)  # Flask static + Core health

    def test_host_csrf_guard_precedes_maily_authorization(self):
        app = self.make_app({"maily"}, services=_services(maily=True))
        client = app.test_client()
        response = client.post("/dashboard/email/create-account")
        self.assertEqual(response.status_code, 400)

    def test_maily_core_blueprint_uses_packaged_routes_and_synthetic_host(self):
        from jinja2 import ChoiceLoader, FileSystemLoader
        from maily_test_host import make_legacy_test_services
        from test_panel import app as synthetic_dashboard

        services = _services()
        services.plugin_ports["maily"] = make_legacy_test_services()
        app = self.make_app({"maily"}, services=services)
        # Core is framework-neutral; the embedding Flask host supplies its
        # existing template directory. Keep this probe on repository templates.
        app.jinja_loader = ChoiceLoader([
            FileSystemLoader(str(synthetic_dashboard.template_folder)),
            app.jinja_loader,
        ])
        app.jinja_env.filters.update(synthetic_dashboard.jinja_env.filters)
        app.config.update({
            "CLIENTS_DB": synthetic_dashboard.config["CLIENTS_DB"],
            "FLAREBO_LAB": "1",
            "MAIL_LAB_UI": True,
            "TESTING": True,
        })
        client = app.test_client()
        with client.session_transaction() as session:
            session["admin_sub"] = "synthetic-admin"
            session["csrf"] = "synthetic-csrf-token"
        response = client.get("/dashboard/email")
        self.assertEqual(response.status_code, 200)
        endpoint = app.extensions["47flare.plugin_manager"].menus[0]["endpoint"]
        self.assertTrue(endpoint.startswith("maily_email_"))
        self.assertIn(endpoint, app.view_functions)

    def test_real_plugin_route_uses_host_authorization(self):
        services = _services()
        services.authorization.allowed = False
        app = self.make_app({"filer"}, services=services)
        response = app.test_client().get("/dashboard/files/" + "a" * 32)
        self.assertEqual(response.status_code, 403)

    def test_missing_incompatible_and_failed_real_plugin_do_not_break_core(self):
        sources = core_plugin_sources()
        for missing_name in TRUSTED_CORE_PLUGINS:
            with self.subTest(missing=missing_name):
                missing_sources = tuple(source for source in sources
                                        if source.manifest.name != missing_name)
                app = self.make_app(set(TRUSTED_CORE_PLUGINS) - {missing_name},
                                    sources=missing_sources,
                                    services=_services(maily=True))
                manager = app.extensions["47flare.plugin_manager"]
                self.assertNotIn(missing_name, manager._instances)
                self.assertEqual(app.test_client().get("/core/health").status_code, 200)

        from dataclasses import replace
        incompatible = tuple(
            replace(source, manifest=replace(source.manifest, api_min="9.0.0"))
            if source.manifest.name == "ticker" else source for source in sources
        )
        app = self.make_app({"ticker"}, sources=incompatible)
        self.assertEqual(app.extensions["47flare.plugin_manager"].states["ticker"], "incompatible")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

        class BrokenRepository(_Repository):
            def initialize_plugin(self, _plugin):
                raise RuntimeError("synthetic repository failure")

        ports = {"maily": _maily_ports()}
        ports["maily"].repository = BrokenRepository()
        broken_services = _services(maily=False)
        broken_services.plugin_ports["maily"] = ports["maily"]
        app = self.make_app({"maily", "ticker"}, services=broken_services)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["maily"], "failed")
        self.assertEqual(manager.states["ticker"], "enabled")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_sql_real_plugin_mounts_only_explicit_synthetic_read_routes(self):
        class Catalog:
            def __call__(self, *_args):
                return None

            def list_authorized(self, *_args):
                return []

        app = self.make_app(
            {"sql-eler"},
            services=_services(sql_catalog=Catalog(), sql_synthetic_factory=lambda: None),
            config=CoreConfig({"sql-eler": {"provider": "synthetic"}}),
        )
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["sql-eler"], "enabled")
        response = app.test_client().get("/dashboard/sql/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"databases": []})
        rules = [rule for rule in app.url_map.iter_rules()
                 if rule.rule.startswith("/dashboard/sql")]
        self.assertTrue(rules)
        self.assertTrue(all(rule.methods <= {"GET", "HEAD", "OPTIONS"} for rule in rules))


if __name__ == "__main__":
    unittest.main()
