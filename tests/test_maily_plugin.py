"""Core v1 lifecycle, compatibility and isolation tests for the Maily plugin."""
import unittest
import sqlite3
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from flask import Blueprint, Flask

import test_panel as f
from maily import CoreMailyPlugin, MailyCompatibilityError, PublicEmailAPI, create_plugin, manifest_data
from maily.core_adapter import MailyHostUnavailable, require_injected_core
from maily_test_host import make_legacy_test_services


class _CoreContext:
    def __init__(self, services=None, plugin_ports=None):
        self.config={}
        if services is None:
            services = SimpleNamespace(plugin_ports=plugin_ports or {})
        elif not hasattr(services, 'plugin_ports'):
            services.plugin_ports = {}
        self.services=services
        self.blueprints=[]
        self.permissions=[]
        self.menus=[]
    def add_blueprint(self, blueprint, **options): self.blueprints.append((blueprint,options))
    def add_permission(self, permission): self.permissions.append(permission)
    def add_menu_item(self, item): self.menus.append(item)


class _Repo:
    def initialize_plugin(self,_name): return None
    def transaction(self): raise AssertionError('legacy SQL path not used by public API test')
    def resolve_active_mailbox(self, owner, address):
        from maily.contracts import EmailMailbox
        return EmailMailbox(address=address,domain='example.test',quota_bytes=1024)


class MailyPluginTests(unittest.TestCase):
    def test_core_controls_explicit_activation_and_plugin_has_no_enabled_default(self):
        self.assertFalse(hasattr(CoreMailyPlugin(),'enabled'))
        manifest=manifest_data()
        self.assertEqual((manifest['name'],manifest['api_min'],manifest['api_max']),
                         ('maily','1.1.0','1.1.0'))
        # Core's activate(enabled=()) does not call a loader. This verifies the
        # Maily factory is a zero-side-effect lazy target, not a second registry.
        with patch('maily.plugin.import_module',side_effect=AssertionError('factory imported routes')):
            plugin=create_plugin()
        self.assertIsInstance(plugin,CoreMailyPlugin)

    def test_core_v1_without_repository_extension_fails_before_importing_routes(self):
        # Common Core services alone do not include the Maily feature ports.
        context=_CoreContext(services=SimpleNamespace(identity=object(),authorization=object(),audit=object(),
            delegation=None,client_context=lambda:None,hosting_context=lambda _id:None))
        plugin=create_plugin()
        with patch('maily.plugin.import_module',side_effect=AssertionError('route imports before compatibility')):
            with self.assertRaisesRegex(MailyCompatibilityError, r"plugin_ports\['maily'\]"):
                plugin.register(context)
        self.assertEqual(context.blueprints,[])

    def test_complete_contract_registers_only_through_core_context(self):
        context=_CoreContext(plugin_ports={'maily':make_legacy_test_services()})
        plugin=create_plugin()
        with patch('maily.plugin.import_module') as importer:
            email=SimpleNamespace(bp=Blueprint('email_manager',__name__))
            settings=SimpleNamespace(bp=Blueprint('settings',__name__))
            importer.side_effect=[email,settings]
            plugin.register(context)
        self.assertEqual([x[1]['permission'] for x in context.blueprints],
                         ['email:manage','settings:manage'])
        self.assertIn('email:manage',context.permissions)
        self.assertEqual({x['key'] for x in context.menus},{'maily.email','maily.settings'})

    def test_repository_failure_is_propagated_to_core_lifecycle(self):
        services=make_legacy_test_services()
        class FailedRepository:
            def transaction(self): raise RuntimeError('fixture repository unavailable')
            def resolve_active_mailbox(self,*_): raise RuntimeError('fixture repository unavailable')
            def initialize_plugin(self,_name): raise RuntimeError('fixture repository unavailable')
        services=services.__class__(services.identity,services.authorization,services.clients,
            services.hosting,services.audit,services.configuration,FailedRepository())
        context=_CoreContext(plugin_ports={'maily':services})
        plugin=create_plugin()
        with patch('maily.plugin.import_module',side_effect=[SimpleNamespace(bp=Blueprint('e',__name__)),
                                                              SimpleNamespace(bp=Blueprint('s',__name__))]):
            plugin.register(context)
        with self.assertRaisesRegex(RuntimeError,'repository unavailable'):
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
        context=_CoreContext(plugin_ports={'maily':services})
        plugin=create_plugin()
        with patch('maily.plugin.import_module') as importer:
            importer.side_effect=[SimpleNamespace(bp=Blueprint('maily_email',__name__)),
                                  SimpleNamespace(bp=Blueprint('maily_settings',__name__))]
            plugin.register(context)
        app=Flask(__name__)
        self.assertNotIn('maily.core',app.extensions)
        for blueprint, _options in context.blueprints:
            app.register_blueprint(blueprint)
        with app.app_context():
            self.assertIs(require_injected_core(),services)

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

        initialized=[]
        repo=SQLiteMailRepository(connection_factory,initializer=initialized.append)
        with repo.transaction() as db:
            db.execute('INSERT INTO sample VALUES (?)',('committed',))
        with self.assertRaises(RuntimeError):
            with repo.transaction() as db:
                db.execute('INSERT INTO sample VALUES (?)',('rolled-back',))
                raise RuntimeError('synthetic failure')
        self.assertEqual(database.execute('SELECT value FROM sample').fetchall(),[('committed',)])
        self.assertEqual(initialized,[])
        repo.initialize_plugin('maily')
        self.assertEqual(initialized,['maily'])
        with self.assertRaises(ValueError):
            repo.initialize_plugin('other')

    def test_runtime_has_no_legacy_core_fallback_or_direct_app_blueprint_registration(self):
        from pathlib import Path
        root=Path(__file__).parents[1]
        runtime='\n'.join(path.read_text(encoding='utf-8') for path in
                           (root/'maily').rglob('*.py'))
        self.assertNotIn('legacy_core_services',runtime)
        self.assertNotIn('app.register_blueprint',runtime)
        self.assertNotIn('before_request', (root/'maily'/'core_adapter.py').read_text(encoding='utf-8'))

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
