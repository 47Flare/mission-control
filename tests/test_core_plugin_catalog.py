"""End-to-end composition checks for the real Core plugin packages."""
import unittest
from unittest.mock import patch

from core import create_core_app
from core.contracts import (AuthorizationDecision, ClientContext, CoreConfig,
                            CoreServices, Identity, HostingContext)
from core.plugin_sources import TRUSTED_CORE_PLUGINS, core_plugin_sources


class _Host:
    def __init__(self):
        self.allowed = True
        self.permissions = []

    def current_identity(self):
        return Identity("synthetic-admin", "synthetic-account", "superadmin")

    def authorize(self, _request):
        self.permissions.append(_request.permission)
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


class _HostingPort:
    def list_for_current_account(self):
        return []

    def get_for_current_account(self, _hosting_id):
        return None


def _maily_ports():
    from maily_test_host import make_legacy_test_services
    return make_legacy_test_services()


def _services(*, filer_adapter=None, maily=False, sql_catalog=None,
              sql_synthetic_factory=None):
    host = _Host()
    ports = {}
    if filer_adapter is not None:
        ports["filer"] = {"read_adapter": filer_adapter, "protocol_version": 2}
    if maily:
        from maily_core_test_host import plugin_ports, ResourceRegistryProvider
        ports.update(plugin_ports())
        # Maily's approved feature adapter is distinct from Core capabilities.
        # Composition tests must inject it explicitly just like the host does.
        ports["maily"] = _maily_ports()
        resource_registry = ResourceRegistryProvider()
    else:
        resource_registry = None
    if sql_catalog is not None:
        ports["sql-eler"] = {"catalog_resolver": sql_catalog,
                              "synthetic_factory": sql_synthetic_factory}
    ports["hosting"] = _HostingPort()
    return CoreServices(
        identity=host,
        authorization=host,
        audit=host,
        client_context=lambda: ClientContext(
            "synthetic-account", "synthetic-account", False),
        hosting_context=lambda hosting_id: HostingContext(hosting_id, "synthetic-account"),
        plugin_ports=ports,
        resource_registry=resource_registry,
    )


class CorePluginCatalogTests(unittest.TestCase):
    def make_app(self, enabled, *, services=None, sources=None, config=None):
        sources = core_plugin_sources(allow_source_tree=True) if sources is None else sources
        return create_core_app(
            secret_key="synthetic-core-key-at-least-32-bytes",
            services=services or _services(),
            sources=sources,
            trusted_plugins=TRUSTED_CORE_PLUGINS,
            enabled_plugins=enabled,
            config=config,
        )

    def test_catalog_has_five_present_sources_and_hosting_is_allowlisted_optional(self):
        sources = core_plugin_sources(allow_source_tree=True)
        self.assertEqual({source.manifest.name for source in sources},
                         {"filer", "maily", "sql-eler", "ticker", "hosting"})
        ticker = next(source for source in sources if source.manifest.name == "ticker")
        maily = next(source for source in sources if source.manifest.name == "maily")
        self.assertEqual(ticker.port_keys,
                         ("core.plugin_storage", "core.account_context"))
        self.assertEqual(maily.resource_read_types,
                         ("maily.domain", "maily.mailbox"))
        self.assertEqual(maily.resource_read_relations, ())
        self.assertEqual(next(source for source in sources if source.manifest.name == "ticker")
                         .resource_read_types, ())
        self.assertIn("core.dns_resolver", maily.port_keys)
        self.assertIn("core.customer_storage", maily.port_keys)
        storage_approvals = {
            source.manifest.name for source in sources
            if "core.customer_storage" in source.port_keys
        }
        self.assertEqual(storage_approvals, {"maily"})
        self.assertEqual(TRUSTED_CORE_PLUGINS,
                         frozenset({"filer", "maily", "sql-eler", "ticker", "hosting"}))
        # Discovery with no activation must never invoke a package importer.
        from unittest.mock import patch
        with patch("core.plugins.importlib.import_module",
                   side_effect=AssertionError("discovery imported plugin code")):
            app = self.make_app(())
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(set(manager.states.values()), {"disabled"})

    def test_disabled_optional_packages_can_be_absent_without_breaking_core(self):
        from unittest.mock import patch

        with patch("core.plugins.importlib.import_module",
                   side_effect=ModuleNotFoundError("synthetic optional package absent")):
            app = self.make_app(())
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(set(manager.states.values()), {"disabled"})
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_verified_installed_source_can_remain_disabled_without_import(self):
        from unittest.mock import patch
        from core.plugin_distributions import PluginDistributionError

        verified_distribution = object()
        manifest = {
            "name": "ticker", "version": "1.0.1",
            "entrypoint": "ticker_gateway:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0", "dependencies": [],
        }

        def resolve(**kwargs):
            if kwargs["distribution_name"] == "47flare-ticker-plugin":
                return verified_distribution
            raise PluginDistributionError("plugin distribution is missing: synthetic")

        with (patch("core.plugin_sources.resolve_installed_plugin", side_effect=resolve),
              patch("core.plugin_sources.read_verified_manifest", return_value=manifest),
              patch("core.plugin_sources.load_verified_plugin",
                    side_effect=AssertionError("disabled distribution code was loaded")) as load):
            sources = core_plugin_sources(allow_source_tree=False)
            self.assertEqual([source.manifest.name for source in sources], ["ticker"])
            app = self.make_app((), sources=sources)

        manager = app.extensions["47flare.plugin_manager"]
        self.assertIn("ticker", manager.sources)  # verified distribution was discovered
        self.assertEqual(manager.states["ticker"], "disabled")
        self.assertEqual(manager.diagnostics["ticker"]["code"], "disabled_by_configuration")
        self.assertNotIn("ticker", manager._instances)
        self.assertEqual(app.test_client().get("/ticker/health").status_code, 404)
        load.assert_not_called()

    def test_one_missing_package_does_not_prevent_independent_plugins(self):
        from dataclasses import replace

        source_names = {source.manifest.name
                        for source in core_plugin_sources(allow_source_tree=True)}
        for missing_name in source_names:
            with self.subTest(missing=missing_name):
                sources = tuple(
                    replace(source, loader=lambda: (_ for _ in ()).throw(
                        ModuleNotFoundError("synthetic optional package absent")))
                    if source.manifest.name == missing_name else source
                    for source in core_plugin_sources(allow_source_tree=True)
                )
                app = self.make_app(source_names, sources=sources,
                                    services=_services(maily=True))
                manager = app.extensions["47flare.plugin_manager"]
                self.assertEqual(manager.states[missing_name], "failed")
                self.assertEqual(set(manager._instances), source_names - {missing_name})
                self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_hosting_absence_does_not_block_four_available_plugins(self):
        sources = tuple(source for source in core_plugin_sources(allow_source_tree=True)
                        if source.manifest.name != "hosting")
        source_names = {source.manifest.name for source in sources}
        self.assertEqual(source_names, {"filer", "maily", "sql-eler", "ticker"})
        app = self.make_app(source_names | {"hosting"}, sources=sources,
                            services=_services(maily=True))
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["hosting"], "missing")
        self.assertEqual(set(manager._instances), source_names)
        self.assertEqual(app.test_client().get("/hosting").status_code, 404)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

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

    def test_host_ports_are_visible_only_to_allowlisted_plugins(self):
        services = _services(maily=True)
        resolver = object()
        customer_storage = object()
        services.plugin_ports["core.dns_resolver"] = resolver
        services.plugin_ports["core.customer_storage"] = customer_storage
        app = self.make_app({"maily", "ticker"}, services=services)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertIs(
            manager._scoped_services(manager.sources["maily"])
            .plugin_ports["core.dns_resolver"], resolver)
        self.assertIs(
            manager._scoped_services(manager.sources["maily"])
            .plugin_ports["core.customer_storage"], customer_storage)
        self.assertNotIn(
            "core.dns_resolver",
            manager._scoped_services(manager.sources["ticker"]).plugin_ports)
        self.assertNotIn(
            "core.customer_storage",
            manager._scoped_services(manager.sources["ticker"]).plugin_ports)

    def test_one_plugin_manifest_can_be_updated_without_replacing_peer_sources(self):
        from dataclasses import replace
        from flask import Blueprint

        sources = core_plugin_sources(allow_source_tree=True)

        class UpdatedTickerImplementation:
            def register(self, context):
                blueprint = Blueprint("ticker_independent_update", __name__)
                blueprint.add_url_rule("/ticker/revision", "revision",
                                       lambda: "synthetic-v1", methods=["GET"])
                context.add_blueprint(blueprint, permission="ticker:view")

            def initialize(self, _context):
                return None

            def shutdown(self, _context):
                return None

        updated = tuple(
            replace(source,
                    manifest=replace(source.manifest, version="1.0.1"),
                    loader=UpdatedTickerImplementation)
            if source.manifest.name == "ticker" else source for source in sources
        )
        app = self.make_app({"ticker"}, sources=updated)
        manager = app.extensions["47flare.plugin_manager"]
        source_names = {source.manifest.name for source in sources}
        self.assertEqual(manager.states["ticker"], "enabled")
        self.assertEqual(manager.sources["ticker"].manifest.version, "1.0.1")
        self.assertEqual(set(manager.sources), source_names)
        self.assertIn("ticker_independent_update.revision", app.view_functions)
        self.assertEqual(app.test_client().get("/ticker/revision").status_code, 200)
        for name in source_names - {"ticker"}:
            original = next(source for source in sources if source.manifest.name == name)
            self.assertIs(manager.sources[name], original)

    def test_all_five_present_real_packages_compose_together_and_disabled_is_clean(self):
        source_names = {source.manifest.name
                        for source in core_plugin_sources(allow_source_tree=True)}
        app = self.make_app(source_names, services=_services(maily=True))
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(set(manager._instances), source_names)
        self.assertEqual(set(manager.states.values()), {"enabled"})
        stopped = self.make_app(())
        self.assertEqual(stopped.extensions["47flare.plugin_manager"]._instances, {})
        self.assertEqual(len(list(stopped.url_map.iter_rules())), 2)  # Flask static + Core health

    def test_maily_admin_inventory_renders_unconfigured_without_remote_contact(self):
        app = self.make_app({"maily"}, services=_services(maily=True))
        with patch("maily.handlers.email_manager.create_read_adapter",
                   side_effect=AssertionError("Stalwart must remain offline")):
            response = app.test_client().get("/dashboard/email")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Não configurado".encode(), response.data)

    def test_host_csrf_guard_precedes_maily_authorization(self):
        app = self.make_app({"maily"}, services=_services(maily=True))
        client = app.test_client()
        response = client.post("/dashboard/email/create-account")
        self.assertEqual(response.status_code, 400)

    def test_maily_granular_route_permissions_and_csrf_precede_authorization(self):
        services = _services(maily=True)
        app = self.make_app({"maily"}, services=services)
        manager = app.extensions["47flare.plugin_manager"]
        expected = {
            ("maily_email_read.admin_list", "GET"): "email:view",
            ("maily_email_manage.create_account_request", "POST"): "email:manage",
            ("maily_settings_read.mail_server", "GET"): "settings:infrastructure-view",
            ("maily_settings_manage.test_mail_server", "POST"):
                "settings:infrastructure-manage",
        }
        self.assertTrue(all(manager._route_policies.get(key) == value
                            for key, value in expected.items()))

        for endpoint in {key[0] for key in expected}:
            app.view_functions[endpoint] = lambda: ("synthetic-ok", 200)
        client = app.test_client()
        for path, endpoint, permission in (
            ("/dashboard/email", "maily_email_read.admin_list", "email:view"),
            ("/dashboard/settings/infrastructure/mail",
             "maily_settings_read.mail_server", "settings:infrastructure-view"),
        ):
            with self.subTest(path=path):
                services.identity.permissions.clear()
                self.assertEqual(client.get(path).status_code, 200)
                self.assertEqual(services.identity.permissions, [permission])

        services.identity.permissions.clear()
        denied = client.post("/dashboard/email/create-account")
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(services.identity.permissions, [])

        with client.session_transaction() as session:
            session["_core_csrf_token"] = "synthetic-csrf-token-012345678901"
        services.identity.allowed = False
        denied = client.post("/dashboard/email/create-account",
                             headers={"X-CSRF-Token": "synthetic-csrf-token-012345678901"})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(services.identity.permissions, ["email:manage"])

        services.identity.allowed = True
        services.identity.permissions.clear()
        accepted = client.post("/dashboard/settings/infrastructure/mail/test",
                               headers={"X-CSRF-Token": "synthetic-csrf-token-012345678901"})
        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(services.identity.permissions,
                         ["settings:infrastructure-manage"])

    def test_maily_core_blueprint_uses_packaged_routes_and_synthetic_host(self):
        from jinja2 import ChoiceLoader, FileSystemLoader
        from maily_test_host import make_legacy_test_services
        from test_panel import app as synthetic_dashboard

        services = _services(maily=True)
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
        from types import SimpleNamespace
        with patch("maily.handlers.email_manager.adapter", return_value=SimpleNamespace(
                read_only_inventory=lambda: {"domains": [], "accounts": [],
                                             "counts": {"domains": 0, "accounts": 0}})):
            response = client.get("/dashboard/email")
        self.assertEqual(response.status_code, 200)
        with client.session_transaction() as session:
            session["_core_csrf_token"] = "synthetic-core-csrf-token-1234567890"
        denied_write = client.post("/dashboard/email/domains",
            headers={"X-CSRF-Token": "synthetic-core-csrf-token-1234567890"},
            data={"domain": "write-disabled.example"})
        self.assertEqual(denied_write.status_code, 503)
        from maily.adapters import stalwart_write
        self.assertFalse(stalwart_write.OPERATIONAL_WRITES_ENABLED)
        self.assertFalse(stalwart_write.JMAP_WRITE_ENABLED)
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
        sources = core_plugin_sources(allow_source_tree=True)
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

        # Maily runs its versioned private schema migration during activation.
        app = self.make_app({"maily", "ticker"}, services=_services(maily=True))
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["maily"], "enabled")
        self.assertEqual(manager.diagnostics["maily"]["initialization"], "complete")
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
