"""Core v1 lifecycle, compatibility and isolation tests for the Maily plugin."""
import unittest
import sqlite3
import builtins
import importlib.util
import json
import sys
import tomllib
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from flask import Blueprint, Flask

import test_panel as f
from maily import CoreMailyPlugin, MailyCompatibilityError, PublicEmailAPI, create_plugin, manifest_data
from maily.core_adapter import MailyHostUnavailable, require_injected_core
from maily_test_host import make_legacy_test_services


class _CoreContext:
    def __init__(self, services=None, config=None):
        if services is None:
            services=SimpleNamespace(plugin_ports={})
        if services.plugin_ports:
            from maily_core_test_host import plugin_ports, ResourceView
            ports = plugin_ports()
            ports["core.plugin_storage"] = ports["core.plugin_storage"].for_plugin("maily")
            ports["core.account_directory"] = ports["core.account_directory"].for_plugin(
                "maily", ("email:view", "email:manage"))
            ports["core.service_entitlements"] = ports["core.service_entitlements"].for_plugin(
                "maily", ("email:view", "email:manage"))
            services.plugin_ports = {**ports, **services.plugin_ports}
            services.identity = SimpleNamespace(current_identity=lambda: SimpleNamespace(
                subject_id="synthetic-admin", authenticated=True, role="superadmin"))
            services.authorization = SimpleNamespace(authorize=lambda _request:
                SimpleNamespace(allowed=True))
            services.resources = ResourceView()
        if not hasattr(services, 'audit'):
            services.audit=SimpleNamespace(emit=lambda *_:None)
        if not hasattr(services, 'secrets'):
            services.secrets=None
        self.services=services
        self.resources=getattr(services, 'resources', None)
        self.secrets=getattr(services,'secrets',None)
        self.config=config or {}
        self.blueprints=[]
        self.permissions=[]
        self.menus=[]
    def add_blueprint(self, blueprint, **options): self.blueprints.append((blueprint,options))
    def add_permission(self, permission): self.permissions.append(permission)
    def add_menu_item(self, item): self.menus.append(item)


class _Repo:
    def transaction(self): raise AssertionError('legacy SQL path not used by public API test')
    def resolve_active_mailbox(self, owner, address):
        from maily.contracts import EmailMailbox
        return EmailMailbox(address=address,domain='example.test',quota_bytes=1024)


class MailyPluginTests(unittest.TestCase):
    def test_distribution_metadata_matches_g41_core_catalog_contract(self):
        root = Path(__file__).parents[1]
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        manifest = json.loads((root / "maily" / "plugin-manifest.json").read_text(encoding="utf-8"))
        distribution = json.loads((root / "maily" / "distribution-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["name"], "47flare-maily-plugin")
        self.assertGreaterEqual(tuple(map(int, project["project"]["requires-python"].removeprefix(">=").split("."))), (3, 11))
        self.assertEqual(project["project"]["entry-points"]["47flare.core.plugins"],
                         {"maily": "maily.plugin:create_plugin"})
        self.assertEqual((manifest["name"], manifest["version"], manifest["entrypoint"]),
                         ("maily", project["project"]["version"], "maily.plugin:create_plugin"))
        self.assertEqual((manifest["api_min"], manifest["api_max"]), ("1.1.0", "1.1.0"))
        self.assertEqual(manifest["dependencies"], [])
        # Core's package builder exposes manifest features to package authors.
        # Client alias management is resource-scoped and remains unavailable
        # until exact host scope and JMAP write gates are approved.
        self.assertEqual(manifest["features"], [
            "email-domain-catalogue", "mailbox-catalogue", "mailbox-alias-management",
        ])
        self.assertEqual(manifest["lifecycle"], ["register", "initialize", "shutdown"])
        self.assertEqual(set(manifest["permissions"]), {
            "email:view", "email:manage", "settings:infrastructure-view",
            "settings:infrastructure-manage",
        })
        self.assertEqual({item["key"] for item in manifest["navigation"]},
                         {"maily.email", "maily.client-email", "maily.settings.mail"})
        self.assertEqual(manifest["ai_actions"], [
            "maily.domains.list", "maily.mailboxes.list", "maily.diagnostics.read",
        ])
        self.assertEqual(manifest["services"], ["maily.email"])
        self.assertEqual(manifest["configuration"], [
            "maily.stalwart.api_url", "maily.stalwart.api_key",
            "maily.mail.connection_test_enabled", "maily.stalwart.write_scope"
        ])
        self.assertEqual([field["key"] for field in manifest["configuration_schema"]],
                         manifest["configuration"])
        self.assertTrue(manifest["configuration_schema"][1]["secret"])
        self.assertEqual(distribution["distribution"], project["project"]["name"])
        self.assertEqual(distribution["entry_point_group"], "47flare.core.plugins")

    def test_core_controls_explicit_activation_and_plugin_has_no_enabled_default(self):
        self.assertFalse(hasattr(CoreMailyPlugin(),'enabled'))
        manifest=manifest_data()
        from maily import __version__
        self.assertEqual((manifest['name'],manifest['version'],manifest['api_min'],manifest['api_max']),
                         ('maily',__version__,'1.1.0','1.1.0'))
        # Core's activate(enabled=()) does not call a loader. This verifies the
        # Maily factory is a zero-side-effect lazy target, not a second registry.
        with patch('maily.plugin.create_email_blueprints',side_effect=AssertionError('factory imported routes')):
            with patch('maily.plugin.create_settings_blueprints',side_effect=AssertionError('factory imported routes')):
                plugin=create_plugin()
        self.assertIsInstance(plugin,CoreMailyPlugin)

    def test_core_config_secrets_and_audit_use_the_public_ports(self):
        from maily.plugin import _CoreAuditAdapter, _CoreConfigurationAdapter
        events=[]
        class Secrets:
            def get_secret(self,name): return 'host-secret' if name in {'provider.key','stalwart.api_key'} else None
        config=_CoreConfigurationAdapter({'mode':'read-only','provider.key':'must-not-be-used',
            'stalwart.api_url':'https://mx.example.test',
            'mail.connection_test_enabled':False},Secrets())
        self.assertEqual(config.get('mode'),'read-only')
        self.assertEqual(config.get_secret('provider.key'),'host-secret')
        self.assertEqual(config.get_secret('missing'),'')
        self.assertEqual(config.get('STALWART_API_URL'),'https://mx.example.test')
        self.assertIs(config.get('MAIL_CONNECTION_TEST_ENABLED'),False)
        self.assertEqual(config.get_secret('STALWART_API_KEY'),'host-secret')
        _CoreAuditAdapter(SimpleNamespace(emit=lambda event,fields:events.append((event,fields)))).record(
            'operator','inventory_read','domain:example.test','ok')
        self.assertEqual(events, [])

    def test_core_audit_adapter_emits_contract_fields_without_raw_resource_or_detail(self):
        from maily.plugin import _CoreAuditAdapter
        events=[]
        adapter=_CoreAuditAdapter(SimpleNamespace(
            emit=lambda event,fields:events.append((event,fields)),
            emit_log=lambda event,fields:events.append((event,fields)) or True))
        self.assertTrue(adapter.record("operator", "remote_email_quota",
                                       "person@example.test", "confirmed"))
        event, fields=events[0]
        self.assertEqual(event, "mailbox.quota_changed")
        self.assertEqual(fields["category"], "administration")
        self.assertEqual(fields["result"], "updated")
        self.assertEqual(fields["metadata"]["resource_type"], "mailbox")
        self.assertRegex(fields["metadata"]["resource_hash"], r"^sha256/[a-f0-9]{64}$")
        self.assertNotIn("person@example.test", repr(fields))
        self.assertNotIn("confirmed", repr(fields))
        self.assertTrue(adapter.technical("stalwart.communication_failed"))
        self.assertEqual(events[1][0], "stalwart.communication_failed")
        self.assertNotIn("token", repr(events[1]).lower())

    def test_core_scoped_plugin_settings_are_preferred_and_secrets_do_not_fall_back(self):
        from maily.plugin import _CoreConfigurationAdapter

        class ScopedSettings:
            def get(self, name, default=None):
                return {
                    "maily.stalwart.api_url": "https://scoped.example.test",
                    "maily.mail.connection_test_enabled": False,
                }.get(name, default)

            def get_secret(self, name):
                return "scoped-secret" if name == "maily.stalwart.api_key" else None

        class UnscopedSecrets:
            def get_secret(self, _name):
                return "must-not-escape-scope"

        configuration = _CoreConfigurationAdapter(
            {"stalwart.api_url": "https://legacy.example.test"},
            UnscopedSecrets(), ScopedSettings())
        self.assertEqual(configuration.get("STALWART_API_URL"),
                         "https://scoped.example.test")
        self.assertIs(configuration.get("MAIL_CONNECTION_TEST_ENABLED"), False)
        self.assertEqual(configuration.get_secret("STALWART_API_KEY"), "scoped-secret")
        self.assertEqual(configuration.get_secret("other.secret", ""), "")

    def test_default_stalwart_adapter_reads_scoped_settings_from_request_services(self):
        from flask import jsonify
        from maily.adapters.stalwart import StalwartAdapter
        from maily.core_adapter import bind_request_services
        from maily.plugin import _CoreConfigurationAdapter

        class ScopedSettings:
            def get(self, name, default=None):
                return {
                    "maily.stalwart.api_url": "https://mx.47flare.com",
                }.get(name, default)

            def get_secret(self, name):
                return "scoped-fixture-secret" if name == "maily.stalwart.api_key" else None

        services = replace(make_legacy_test_services(), configuration=
                           _CoreConfigurationAdapter({}, None, ScopedSettings()))
        blueprint = Blueprint("maily_scoped_adapter_probe", __name__)
        bind_request_services(blueprint, services)

        @blueprint.get("/probe")
        def probe():
            adapter = StalwartAdapter()
            return jsonify(endpoint=adapter.base_url, credential_available=bool(adapter.api_key))

        app = Flask("maily_scoped_adapter_probe")
        app.register_blueprint(blueprint)
        response = app.test_client().get("/probe")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {
            "endpoint": "https://mx.47flare.com", "credential_available": True,
        })

    def test_core_manifest_configuration_schema_uses_declared_namespaced_fields(self):
        manifest = manifest_data()
        fields = manifest["configuration_schema"]
        self.assertEqual(tuple(field["key"] for field in fields),
                         tuple(manifest["configuration"]))
        self.assertTrue(all(field["key"].startswith("maily.") for field in fields))
        self.assertTrue(all(field["type"] in {"string", "boolean"} for field in fields))

    def test_core_v1_without_maily_plugin_port_fails_before_importing_routes(self):
        # Core API 1.1.0 host shape, with no trusted Maily feature adapter.
        context=_CoreContext(services=SimpleNamespace(identity=object(),authorization=object(),audit=object(),
            secrets=None,delegation=None,client_context=lambda:None,hosting_context=lambda _id:None,
            plugin_ports={}),config={})
        plugin=create_plugin()
        with patch('maily.plugin.create_email_blueprints',side_effect=AssertionError('route imports before compatibility')):
            with self.assertRaisesRegex(MailyCompatibilityError,'core.plugin_storage'):
                plugin.register(context)
        self.assertEqual(context.blueprints,[])

    def test_complete_contract_registers_only_through_core_context(self):
        feature_ports=make_legacy_test_services()
        # The composition root must not import Maily merely to construct its
        # injected port bundle before Core's verified package loader runs.
        feature_services=SimpleNamespace(**{
            name:getattr(feature_ports,name)
            for name in ('identity','authorization','clients','hosting','repository')
        })
        context=_CoreContext(services=SimpleNamespace(plugin_ports={'maily':feature_services}))
        plugin=create_plugin()
        with patch('maily.plugin.create_email_blueprints') as email_factory, \
             patch('maily.plugin.create_settings_blueprints') as settings_factory:
            email_factory.return_value=(Blueprint('maily_email_read',__name__),
                                        Blueprint('maily_email_manage',__name__))
            settings_factory.return_value=(Blueprint('maily_settings_read',__name__),
                                           Blueprint('maily_settings_manage',__name__))
            plugin.register(context)
        self.assertEqual([x[1]['permission'] for x in context.blueprints],
                         ['email:view','email:manage','settings:infrastructure-view',
                          'settings:infrastructure-manage'])
        self.assertEqual({x['key'] for x in context.menus},{'maily.email','maily.client-email','maily.settings.mail'})
        self.assertEqual({x['endpoint'] for x in context.menus},
                         {'maily_email_read.admin_list','maily_email_read.client_list',
                          'maily_settings_read.mail_server'})
        self.assertIsNotNone(plugin._services.customer_storage)

    def test_real_blueprint_factories_partition_http_methods_without_collisions(self):
        import email_manager
        import settings
        from jinja2 import ChoiceLoader, FileSystemLoader
        email_read,email_manage=email_manager.create_plugin_blueprints()
        settings_read,settings_manage=settings.create_plugin_blueprints()
        app=Flask(__name__)
        app.jinja_loader = ChoiceLoader([
            FileSystemLoader(str(Path(__file__).resolve().parents[1] / 'templates')),
            app.jinja_loader,
        ])
        blueprints=(email_read,email_manage,settings_read,settings_manage)
        for blueprint in blueprints:
            app.register_blueprint(blueprint)
        for template in (
            'client_base.html','maily/email.html','maily/email_domain.html',
            'maily/email_error.html','maily/email_lab.html','maily/client_email.html',
            'maily/settings.html','maily/settings_mail.html',
        ):
            self.assertTrue(app.jinja_env.get_template(template),template)
        routes={(rule.rule,method,rule.endpoint)
                for rule in app.url_map.iter_rules() for method in rule.methods
                if method not in {'HEAD','OPTIONS'}}
        self.assertIn(('/dashboard/email','GET','maily_email_read.admin_list'),routes)
        self.assertIn(('/dashboard/email/create-account','POST',
                       'maily_email_manage.create_account_request'),routes)
        self.assertIn(('/dashboard/email/storage/measure','POST',
                       'maily_email_manage.measure_customer_storage'),routes)
        self.assertIn(('/dashboard/email/<domain>/operations','POST',
                       'maily_email_manage.domain_operation'),routes)
        self.assertIn(('/dashboard/settings/infrastructure/mail','GET',
                       'maily_settings_read.mail_server'),routes)
        self.assertIn(('/dashboard/settings/infrastructure/mail/test','POST',
                       'maily_settings_manage.test_mail_server'),routes)
        policies={email_read.name:'email:view',email_manage.name:'email:manage',
                  settings_read.name:'settings:infrastructure-view',
                  settings_manage.name:'settings:infrastructure-manage'}
        self.assertEqual(len(policies),len(blueprints))
        for blueprint in blueprints:
            methods={method for rule in app.url_map.iter_rules()
                     if rule.endpoint.startswith(blueprint.name+'.')
                     for method in rule.methods if method not in {'HEAD','OPTIONS'}}
            if blueprint in (email_read,settings_read):
                self.assertEqual(methods,{'GET'})
            else:
                self.assertEqual(methods,{'POST'})

        def public_route_surface(target):
            return {(rule.rule,method,target.view_functions[rule.endpoint].__name__)
                    for rule in target.url_map.iter_rules()
                    if rule.rule != '/static/<path:filename>'
                    if not rule.endpoint.endswith('.static')
                    for method in rule.methods if method not in {'HEAD','OPTIONS'}}
        legacy_email=Flask('legacy_email_surface')
        legacy_email.register_blueprint(email_manager.bp)
        legacy_settings=Flask('legacy_settings_surface')
        legacy_settings.register_blueprint(settings.bp)
        plugin_email_routes={item for item in public_route_surface(app) if item[0].startswith('/dashboard/email')
                             or item[0].startswith('/dashboard/client/email')}
        self.assertEqual(plugin_email_routes - public_route_surface(legacy_email), {
            ('/dashboard/email/storage/measure','POST','measure_customer_storage'),
            ('/dashboard/email/associations','POST','associate_remote_domain'),
            ('/dashboard/email/associations/revoke','POST','revoke_remote_domain'),
            ('/dashboard/email/associations/mailbox','POST','associate_remote_mailbox'),
            ('/dashboard/email/associations/mailbox/revoke','POST','revoke_remote_mailbox'),
            ('/dashboard/email/lab-domain-preflight','GET','lab_domain_preflight'),
            ('/dashboard/email/<domain>/operations','POST','domain_operation'),
            ('/dashboard/email/<domain>/accounts/operations','POST','remote_account_operation'),
            ('/dashboard/email/<domain>/mailing-lists','POST','mailing_list_operation'),
            ('/dashboard/client/email/accounts/<path:address>/aliases','POST','client_alias_operation')})
        self.assertEqual(public_route_surface(legacy_email) - plugin_email_routes,set())
        self.assertEqual(
            {item for item in public_route_surface(app) if item[0].startswith('/dashboard/settings')},
            public_route_surface(legacy_settings),
        )
        # The legacy blueprints currently declare no custom lifecycle handlers;
        # factories build routes explicitly instead of cloning Flask internals.
        for legacy,generated in ((email_manager.bp,(email_read,email_manage)),
                                 (settings.bp,(settings_read,settings_manage))):
            for attribute in ('before_request_funcs','after_request_funcs',
                              'teardown_request_funcs','url_value_preprocessors',
                              'url_default_functions'):
                self.assertFalse(any(getattr(legacy,attribute).values()),attribute)
                for blueprint in generated:
                    self.assertFalse(any(getattr(blueprint,attribute).values()),attribute)
            self.assertFalse(legacy.error_handler_spec)
            legacy_processors = [
                processor.__name__
                for processors in legacy.template_context_processors.values()
                for processor in processors
            ]
            for blueprint in generated:
                self.assertEqual(
                    legacy_processors,
                    [
                        processor.__name__
                        for processors in blueprint.template_context_processors.values()
                        for processor in processors
                    ],
                )

    def test_maily_language_preference_negotiation_cookie_and_theme_controls(self):
        from maily.handlers.email_manager import create_plugin_blueprints
        from types import SimpleNamespace
        selected = {"language": "en"}
        preferences = SimpleNamespace(current=lambda: SimpleNamespace(
            language_preference=selected["language"], language=selected["language"],
            theme="system"))
        read, _manage = create_plugin_blueprints(preferences)
        app = Flask("maily_preferences")
        app.register_blueprint(read)

        @app.get("/__maily_preferences_fixture")
        def preferences_fixture():
            from flask import render_template_string
            return render_template_string(
                '<html lang="{{ \'en\' if maily_language()==\'en\' else \'pt-PT\' }}">'
                '<button data-theme-toggle>Theme</button></html>')

        client = app.test_client()
        english = client.get("/__maily_preferences_fixture?lang=pt",
                             headers={"Accept-Language": "pt-PT"})
        self.assertIn(b'<html lang="en">', english.data)
        self.assertIn(b'data-theme-toggle', english.data)
        self.assertNotIn("47flare_lang=", english.headers.get("Set-Cookie", ""))
        selected["language"] = "pt-PT"
        portuguese = client.get("/__maily_preferences_fixture?lang=en",
                                headers={"Accept-Language": "en"})
        self.assertIn(b'<html lang="pt-PT">', portuguese.data)
        self.assertNotIn("47flare_lang=", portuguese.headers.get("Set-Cookie", ""))

    def test_maily_admin_client_and_settings_views_render_in_both_languages(self):
        from maily.handlers.email_manager import create_plugin_blueprints
        from maily.handlers.settings import create_plugin_blueprints as settings_blueprints
        from types import SimpleNamespace
        selected = {"language": "en"}
        preferences = SimpleNamespace(current=lambda: SimpleNamespace(
            language_preference=selected["language"], language=selected["language"],
            theme="system"))
        email_read, _ = create_plugin_blueprints(preferences)
        settings_read, _ = settings_blueprints(preferences)
        app = Flask("maily_localized_views")
        app.testing = True
        from jinja2 import ChoiceLoader, FileSystemLoader
        app.jinja_loader = ChoiceLoader([
            FileSystemLoader(str(Path(__file__).resolve().parents[1] / 'templates')),
            app.jinja_loader,
        ])
        for blueprint in (email_read, settings_read):
            app.register_blueprint(blueprint)

        @app.get("/__maily_localized_fixture/<view>")
        def localized_fixture(view):
            from flask import render_template, request
            if view == "admin":
                return render_template("maily/email.html", sync_status="available", synced_at=None,
                    q="", owner="", lab_ui_enabled=False, csrf="fixture", creation_domains=[],
                    domains=[], admin_filters={})
            if view == "client":
                return render_template("maily/client_email.html", sync_status="unavailable", synced_at=None,
                    lab_ui_enabled=False, domains=[], observed_accounts=[], accounts=[], dns_by_domain={},
                    dns_status_by_domain={})
            if view == "domain":
                return render_template("maily/email_domain.html", row={"domain":"example.test","client_name":None},
                    accounts=[],aliases={},live_accounts=[],live_mailing_lists=[],mailing_lists_status="unavailable",
                    live_dns=[{"type":"ZONE","name":"example.test",
                        "content":"v=DKIM1; p=" + "A" * 400}],dns_status="unavailable",
                    sync_status="available",synced_at=None,
                    inventory_source="stalwart",dns_status_by_domain={},audit_rows=[],
                    dns_checks=[{"kind":"DKIM","name":"selector._domainkey.example.test",
                        "status":"not_configured","expected":["v=DKIM1; p=" + "A" * 400],
                        "published":None}],dns_diagnostic_status="available",live_dkim=[],dkim_status="available")
            if view == "settings":
                return render_template("maily/settings_mail.html", message=None, endpoint="indisponível",
                    credential_available=False, last=None, diagnostic_enabled=False, csrf="fixture")
            if view == "lab":
                return render_template("maily/email_lab.html", admin=True, manage=True,
                    client_id="fixture-client", customers=[],
                    domains=[{"domain":"example.test","state":"active","quota_bytes":1000}],
                    accounts=[{"id":"acct","address":"info@example.test","quota_bytes":1000,
                               "used_bytes":12,"state":"active"}], aliases=[],
                    operations=[{"created_at":"2026-11-13T12:00:00+00:00","action":"create_account",
                                 "domain":"example.test","address":"info@example.test","state":"confirmed",
                                 "resource_state":"confirmed","credential_state":"unknown",
                                 "imap_state":"available","smtp_state":"unavailable"}],
                    limits={"max_domains":2,"max_accounts":5,"total_bytes":5000},
                    allocated=1000,reserved=0,available=4000,
                    message="A quota pretendida é inferior à utilização conhecida.",
                    csrf="fixture",new_idempotency_key=lambda _size:"a"*32,
                    lang="en" if preferences.current().language=="en" else "pt")
            return render_template("maily/email_error.html", message="O serviço de email está indisponível.")

        client = app.test_client()
        cases = (("admin", "Email management", "Gestão de email"),
                 ("client", "Inventory assigned to your organisation.", "Inventário associado à tua organização."),
                 ("domain", "Accounts observed in Stalwart", "Contas observadas no Stalwart"),
                 ("settings", "Mail server", "Servidor de email"),
                 ("lab", "Synthetic provider only", "Apenas fornecedor sintético"),
                 ("error", "The email service is unavailable.", "O serviço de email está indisponível."))
        for view, english, portuguese in cases:
            with self.subTest(view=view):
                selected["language"] = "en"
                response = client.get(f"/__maily_localized_fixture/{view}?lang=pt")
                self.assertIn(b'document.documentElement.lang="en"', response.data)
                self.assertIn(b'<nav class="dock"', response.data)
                self.assertIn(english.encode(), response.data)
                selected["language"] = "pt-PT"
                response = app.test_client().get(f"/__maily_localized_fixture/{view}?lang=en")
                self.assertIn(b'document.documentElement.lang="pt-PT"', response.data)
                self.assertIn(b'<nav class="dock"', response.data)
                self.assertIn(portuguese.encode(), response.data)
                if view == "lab":
                    self.assertIn(b"Nova password", response.data)
                    self.assertIn("Ativa".encode(), response.data)
                    self.assertIn("Criação de caixa".encode(), response.data)
                    self.assertIn("A quota pretendida é inferior à utilização conhecida".encode(), response.data)
                if view == "lab":
                    selected["language"] = "en"
                    response = client.get(f"/__maily_localized_fixture/{view}?lang=en")
                    self.assertIn(b"New password", response.data)
                    self.assertIn(b"Active", response.data)
                    self.assertIn(b"Mailbox creation", response.data)
                    self.assertIn(b"The requested quota is below known usage", response.data)
                if view == "domain":
                    self.assertIn(b'class="maily-dns-diagnostic"', response.data)
                    self.assertIn(b'class="group maily-dns-zone"', response.data)
                    self.assertIn(b"overflow-wrap: anywhere", response.data)
                    self.assertIn(b"word-break: break-word", response.data)

    def test_plugin_registers_owned_handlers_without_root_dashboard_imports(self):
        context=_CoreContext(services=SimpleNamespace(plugin_ports={'maily':make_legacy_test_services()}))
        plugin=create_plugin()
        original_import=builtins.__import__
        forbidden={'email_manager','settings','auth','clients'}

        def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
            if level == 0 and name in forbidden:
                raise AssertionError(f"Plugin imported legacy Dashboard module: {name}")
            return original_import(name,globals,locals,fromlist,level)

        with patch('builtins.__import__',side_effect=guarded_import):
            plugin.register(context)
        self.assertEqual([blueprint.name for blueprint,_ in context.blueprints],
                         ['maily_email_read','maily_email_manage',
                          'maily_settings_read','maily_settings_manage'])

    def test_legacy_facades_delegate_to_plugin_owned_handlers(self):
        import email_manager
        import settings
        import mail_lab_engine
        import stalwart_write
        from maily.handlers import email_manager as email_impl, settings as settings_impl
        from maily.services import mail_lab_engine as engine_impl
        from maily.adapters import stalwart_write as writer_impl
        self.assertIs(email_manager,email_impl)
        self.assertIs(settings,settings_impl)
        self.assertIs(mail_lab_engine,engine_impl)
        self.assertIs(stalwart_write,writer_impl)
        self.assertTrue(callable(email_manager.client_domains))
        self.assertTrue(callable(email_manager.initialise))
        self.assertTrue(callable(settings.initialise))
        self.assertIs(writer_impl.OPERATIONAL_WRITES_ENABLED,False)

    def test_legacy_facades_remain_importable_without_maily_package(self):
        from pathlib import Path
        root=Path(__file__).parents[1]
        original_import=builtins.__import__

        def without_maily(name, globals=None, locals=None, fromlist=(), level=0):
            if name == 'maily' or name.startswith('maily.'):
                raise ModuleNotFoundError("synthetic optional plugin absence",name='maily')
            return original_import(name,globals,locals,fromlist,level)

        for module_name, filename, required in (
            ('email_manager_optional_probe',root/'email_manager.py',('bp','initialise','client_domains')),
            ('settings_optional_probe',root/'settings.py',('bp','initialise')),
            ('mail_engine_optional_probe',root/'mail_lab_engine.py',()),
            ('stalwart_write_optional_probe',root/'stalwart_write.py',
             ('OPERATIONAL_WRITES_ENABLED','TEST_WRITE_AUTHORIZED','TEST_WRITE_SCOPE',
              'C4_ATOMIC_ID_PRECONDITION_VERIFIED')),
        ):
            spec=importlib.util.spec_from_file_location(module_name,filename)
            module=importlib.util.module_from_spec(spec)
            with patch('builtins.__import__',side_effect=without_maily):
                spec.loader.exec_module(module)
            self.assertTrue(all(hasattr(module,name) for name in required))

    def test_functional_package_has_no_root_dashboard_handler_imports(self):
        import ast
        from pathlib import Path
        package=Path(__file__).parents[1]/'maily'
        forbidden={'email_manager','settings','auth','clients'}
        for path in package.rglob('*.py'):
            # Host-only bridge for the legacy Flask composition. The modular
            # entry point never imports it; that host injects the same ports.
            if path.name == 'legacy_host.py':
                continue
            tree=ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                names=[]
                if isinstance(node,ast.Import): names=[alias.name.split('.')[0] for alias in node.names]
                elif isinstance(node,ast.ImportFrom) and node.module and node.level == 0:
                    names=[node.module.split('.')[0]]
                self.assertFalse(forbidden.intersection(names),
                                 f"{path.relative_to(package)} imports a root module")

    def test_modular_entrypoint_does_not_import_the_legacy_host_bridge(self):
        import ast
        from pathlib import Path
        entrypoint=Path(__file__).parents[1]/'maily'/'plugin.py'
        tree=ast.parse(entrypoint.read_text(encoding='utf-8'))
        imported=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Import): imported.extend(alias.name for alias in node.names)
            elif isinstance(node,ast.ImportFrom) and node.module:
                imported.append(node.module)
        self.assertFalse(any('legacy_host' in name for name in imported))

    def test_initialize_does_not_touch_repository_or_services(self):
        services=make_legacy_test_services()
        class FailedRepository:
            def transaction(self): raise RuntimeError('fixture repository unavailable')
            def resolve_active_mailbox(self,*_): raise RuntimeError('fixture repository unavailable')
        services=services.__class__(services.identity,services.authorization,services.clients,
            services.hosting,services.audit,services.configuration,FailedRepository())
        context=_CoreContext(services=SimpleNamespace(plugin_ports={'maily':services}))
        plugin=create_plugin()
        with patch('maily.plugin.create_email_blueprints',
                   return_value=(Blueprint('e1',__name__),Blueprint('e2',__name__))), \
             patch('maily.plugin.create_settings_blueprints',
                   return_value=(Blueprint('s1',__name__),Blueprint('s2',__name__))):
            plugin.register(context)
        plugin.initialize(context)

    def test_public_mailbox_api_uses_repository_port_and_returns_no_internal_identifiers(self):
        services=make_legacy_test_services()
        services=services.__class__(services.identity,services.authorization,services.clients,
            services.hosting,services.audit,services.configuration,_Repo())
        class Auth:
            allowed=True
            def authorize_mailbox(self,*_): return self.allowed
        services=services.__class__(services.identity,Auth(),services.clients,services.hosting,
                                    services.audit,services.configuration,services.repository)
        class Clients:
            def is_active_account(self,_): return True
        services=services.__class__(services.identity,services.authorization,Clients(),
            services.hosting,services.audit,services.configuration,services.repository)
        class Hosting:
            def domain_email_authorized(self,*_): return True
        services=services.__class__(services.identity,services.authorization,services.clients,
            Hosting(),services.audit,services.configuration,services.repository)
        result=PublicEmailAPI(services).resolve_authorized_mailbox(
            'actor','owner','owner','box@example.test')
        self.assertEqual((result.address,result.domain,result.quota_bytes),
                         ('box@example.test','example.test',1024))
        self.assertFalse(hasattr(result,'client_id'))
        self.assertFalse(hasattr(result,'mailbox_id'))

    def test_host_access_fails_closed_without_explicit_injection(self):
        with self.assertRaises(MailyHostUnavailable):
            require_injected_core()

    def test_service_bundle_is_attached_only_when_core_commits_blueprint(self):
        services=make_legacy_test_services()
        sink=SimpleNamespace(emit=lambda *_:None)
        context=_CoreContext(services=SimpleNamespace(plugin_ports={'maily':services},audit=sink,secrets=None))
        plugin=create_plugin()
        observed=[]
        def make_pair(prefix):
            result=[]
            for index in range(2):
                blueprint=Blueprint(f'{prefix}_{index}',__name__)
                def handler():
                    from maily.core_adapter import get_core
                    observed.append('handler')
                    return 'ok' if get_core() is not None else 'missing', 200
                blueprint.add_url_rule(f'/{prefix}/{index}','probe',handler,methods=['GET'])
                result.append(blueprint)
            return tuple(result)
        with patch('maily.plugin.create_email_blueprints',
                   return_value=make_pair('email')), \
             patch('maily.plugin.create_settings_blueprints',
                   return_value=make_pair('settings')):
            plugin.register(context)
        app=Flask(__name__)
        guard_order=[]
        app.before_request(lambda:guard_order.append('core_guard'))
        for blueprint, _options in context.blueprints:
            app.register_blueprint(blueprint)
        response=app.test_client().get('/email/0')
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.get_data(as_text=True),'ok')
        self.assertEqual(guard_order,['core_guard'])
        self.assertEqual(observed,['handler'])

    def test_sqlite_repository_preserves_commit_rollback_and_has_no_import_side_effect(self):
        from maily.adapters.sqlite_repository import SQLiteMailRepository
        database=sqlite3.connect(':memory:')
        database.execute('CREATE TABLE sample (value TEXT)')
        database.commit()

        @contextmanager
        def connection_factory():
            try:
                with database:
                    yield database
            finally:
                pass

        repo=SQLiteMailRepository(connection_factory)
        with repo.transaction() as db:
            db.execute('INSERT INTO sample VALUES (?)',('committed',))
        with self.assertRaises(RuntimeError):
            with repo.transaction() as db:
                db.execute('INSERT INTO sample VALUES (?)',('rolled-back',))
                raise RuntimeError('synthetic failure')
        self.assertEqual(database.execute('SELECT value FROM sample').fetchall(),[('committed',)])

    def test_maily_schema_initializes_in_private_database_without_core_tables(self):
        from maily.adapters.sqlite_repository import SQLiteMailRepository
        from maily.handlers import email_manager as handler

        database=sqlite3.connect(':memory:')
        database.row_factory=sqlite3.Row
        database.execute('PRAGMA foreign_keys=ON')

        @contextmanager
        def connection_factory():
            try:
                with database:
                    yield database
            finally:
                pass

        services=replace(make_legacy_test_services(),
                         repository=SQLiteMailRepository(connection_factory))
        app=Flask(__name__)
        app.extensions['maily.core']=services
        with app.app_context():
            handler.initialise()
        tables={row['name'] for row in database.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn('email_domains',tables)
        self.assertIn('maily_email_account_service_links',tables)
        self.assertIn('maily_remote_operations',tables)
        self.assertNotIn('clients',tables)
        self.assertNotIn('assignments',tables)
        self.assertFalse(database.execute(
            'PRAGMA foreign_key_list(email_domains)').fetchall())
        self.assertEqual({row['name'] for row in database.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger'")},set())

    def test_core_private_migration_is_versioned_idempotent_and_preserves_rows(self):
        from maily.migrations import MIGRATIONS
        from maily_core_test_host import MemoryPluginStorage
        storage = MemoryPluginStorage()
        self.assertEqual(storage.migrate(MIGRATIONS), 3)
        with storage.transaction() as db:
            db.execute("INSERT INTO maily_domain_service_links "
                       "(domain,account_id,service_id,created_at) VALUES(?,?,?,?)",
                       ("example.test", "acct-a", "svc-a", "now"))
        self.assertEqual(storage.migrate(MIGRATIONS), 3)
        with storage.transaction() as db:
            row = db.execute("SELECT account_id,service_id FROM maily_domain_service_links "
                             "WHERE domain=?", ("example.test",)).fetchone()
            tables = {item[0] for item in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(tuple(row), ("acct-a", "svc-a"))
        self.assertIn("maily_domain_service_links", tables)
        self.assertNotIn("core_resources", tables)
        self.assertEqual(storage.db.execute("PRAGMA user_version").fetchone()[0], 3)

    def test_contract_limits_fail_closed_at_boundary_and_when_unknown(self):
        from maily.core_limits import (MailServiceSnapshot, MailyServiceUnavailable,
                                       enforce_account_quota)
        snapshot = MailServiceSnapshot("svc", {
            "mailboxes": {"value": 2, "unit": "count"},
            "storage": {"value": 1000, "unit": "bytes"},
        })
        view = enforce_account_quota(snapshot, mailbox_count=1,
                                     allocated_bytes=800, used_bytes=400)
        self.assertEqual(view["max_mailboxes"], 2)
        with self.assertRaises(MailyServiceUnavailable):
            enforce_account_quota(snapshot, mailbox_count=2,
                                  allocated_bytes=800, used_bytes=400, creating=True)
        with self.assertRaises(MailyServiceUnavailable):
            enforce_account_quota(MailServiceSnapshot("svc", {}), mailbox_count=0,
                                  allocated_bytes=0, used_bytes=0)

    def test_runtime_has_no_legacy_core_fallback_or_direct_app_blueprint_registration(self):
        from pathlib import Path
        root=Path(__file__).parents[1]
        runtime='\n'.join(path.read_text(encoding='utf-8') for path in
                           (root/'maily').rglob('*.py'))
        self.assertNotIn('legacy_core_services',runtime)
        self.assertNotIn('app.register_blueprint',runtime)
        self.assertNotIn('app.before_request',runtime)
        self.assertNotIn('app.extensions[',runtime)

    def test_stalwart_unavailable_is_controlled_and_uses_only_injected_fake(self):
        from maily.adapters.stalwart import create_read_adapter
        from maily.errors import EmailProviderError
        class Unavailable:
            def list_principals(self,_resource_type):
                raise EmailProviderError('Fornecedor de email indisponível')
        with f.app.app_context():
            previous=f.app.extensions.get('maily.stalwart.read_factory')
            f.app.extensions['maily.stalwart.read_factory']=Unavailable
            try:
                adapter=create_read_adapter()
                with self.assertRaisesRegex(EmailProviderError,'indisponível'):
                    adapter.list_principals('domain')
            finally:
                if previous is None: f.app.extensions.pop('maily.stalwart.read_factory',None)
                else: f.app.extensions['maily.stalwart.read_factory']=previous

    def test_disabled_or_missing_ticker_and_stalwart_have_no_import_side_effects(self):
        import ast
        from pathlib import Path
        package=Path(__file__).parents[1]/'maily'
        imports=[]
        for path in package.rglob('*.py'):
            tree=ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if isinstance(node,ast.Import): imports.extend(alias.name for alias in node.names)
                elif isinstance(node,ast.ImportFrom) and node.module: imports.append(node.module)
        self.assertFalse(any(name=='ticker' or name.startswith('ticker.') or
                             name=='support' or name.startswith('support.') for name in imports))
        # Importing the package and constructing a plugin does not import the
        # optional network adapter; it is loaded only by a view's factory.
        for module in ('maily', 'maily.api', 'maily.plugin', 'maily.core_adapter'):
            path=(package/'__init__.py') if module=='maily' else package.parent/(module.replace('.','/')+'.py')
            tree=ast.parse(path.read_text(encoding='utf-8'))
            names=[]
            for node in ast.walk(tree):
                if isinstance(node,ast.Import): names.extend(alias.name for alias in node.names)
                elif isinstance(node,ast.ImportFrom) and node.module: names.append(node.module)
            self.assertNotIn('requests',names,module)
            self.assertNotIn('clients',names,module)


if __name__=='__main__': unittest.main(verbosity=2)
