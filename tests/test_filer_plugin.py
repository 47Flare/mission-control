"""Contract tests against the public Core Plugin API v1 shape."""
import ast
import base64
import importlib
import inspect
import json
import os
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from flask import Flask

import filer_plugin
from filer_plugin.api import CoreFileAPIv1, CoreServicesFileAuthorization
from filer_plugin.manifest import PLUGIN_MANIFEST


HOST = '1' * 32
OTHER_HOST = '2' * 32
OWNER = 'a' * 32
OTHER_ACCOUNT = 'b' * 32
DELEGATE_ACCOUNT = 'c' * 32


@dataclass(frozen=True)
class Identity:
    subject_id: str
    account_id: str | None
    role: str
    authenticated: bool = True


@dataclass(frozen=True)
class ClientContext:
    owner_account_id: str
    access_account_id: str
    delegated: bool = False


@dataclass(frozen=True)
class HostingContext:
    hosting_id: str
    owner_account_id: str


@dataclass(frozen=True)
class AuthorizationRequest:
    identity: Identity
    permission: str
    client: ClientContext | None = None
    hosting: HostingContext | None = None
    resource_id: str | None = None


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str = ''
    delegation_id: str | None = None


class Services:
    def __init__(self):
        self.current = Identity('synthetic-admin', OWNER, 'superadmin')
        self.hosts = {HOST: HostingContext(HOST, OWNER),
                      OTHER_HOST: HostingContext(OTHER_HOST, OTHER_ACCOUNT)}
        self.client = ClientContext(OWNER, OWNER)
        self.denied = False
        self.delegation_active = True
        self.requests = []

        class IdentityService:
            def current_identity(inner_self):
                return self.current

        class Authorization:
            def authorize(inner_self, request):
                self.requests.append(request)
                if self.denied or request.hosting is None:
                    return AuthorizationDecision(False)
                if request.identity.role == 'superadmin':
                    return AuthorizationDecision(request.permission == 'files:view')
                if request.permission != 'files:view' or request.client is None:
                    return AuthorizationDecision(False)
                if request.hosting.owner_account_id != request.client.owner_account_id:
                    return AuthorizationDecision(False)
                if request.client.delegated:
                    return AuthorizationDecision(True, delegation_id='delegation-1')
                return AuthorizationDecision(request.client.access_account_id == request.client.owner_account_id)

        class Delegation:
            def revalidate(inner_self, delegation_id):
                return delegation_id == 'delegation-1' and self.delegation_active

        self.identity = IdentityService()
        self.authorization = Authorization()
        self.delegation = Delegation()
        self.audit = object()
        self.plugin_ports = {}

    def client_context(self):
        return self.client

    def hosting_context(self, hosting_id):
        return self.hosts.get(hosting_id)


class StageContext:
    def __init__(self, services, config=None, authorization_request_factory=None):
        self.name = 'filer'
        self.services = services
        self.config = {} if config is None else config
        self.services.plugin_ports['filer'] = self.config
        self.authorization_request_factory = authorization_request_factory
        self.blueprints, self.menus, self.permissions = [], [], []

    def add_blueprint(self, blueprint, **options):
        if not options.get('permission'):
            raise ValueError('permission required')
        self.blueprints.append((blueprint, options))

    def add_menu_item(self, item):
        self.menus.append(item)

    def add_permission(self, permission):
        self.permissions.append(permission)


class FailingMenuContext(StageContext):
    def add_menu_item(self, item):
        raise RuntimeError('synthetic registration failure')


class SyntheticReadService:
    def __init__(self, core=None):
        self.core = core
        self.contents = {'public.txt': b'approved synthetic content',
                         'folder/<script>.txt': b'<script>alert("x")</script>'}

    def __call__(self, hosting_id, actor, operation, path='', *, authorization_context=None, **args):
        from file_service import FileAccessContext
        context = FileAccessContext.from_claim(hosting_id, actor, authorization_context)
        return self.execute(context, operation, path, **args)

    def execute(self, context, operation, path='', **args):
        if operation == 'list':
            rows = []
            for item in self.contents:
                if path and not item.startswith(path + '/'):
                    continue
                name = item[len(path) + 1:] if path else item
                if '/' not in name and args.get('query', '').casefold() in name.casefold():
                    rows.append({'name': name, 'directory': False,
                                 'size': len(self.contents[item]), 'mtime': 1})
            if path == '':
                rows.append({'name': 'folder', 'directory': True, 'size': 0, 'mtime': 1})
            return rows
        if operation == 'read' and path in self.contents:
            if self.core is not None and path == 'public.txt':
                self.core.denied = True
            return {'data': base64.b64encode(self.contents[path]).decode('ascii')}
        raise ValueError('synthetic service denies operation')


class FakeManager:
    """Minimal behavior model from core.plugins; tests plugin contract, not Core internals."""
    def __init__(self, app, services):
        self.app, self.services = app, services

    def activate(self, *, present=True, enabled=True, compatible=True, config=None,
                 authorization_request_factory=None,
                 factory=filer_plugin.create_plugin, fail_initialize=False):
        if not present or not compatible or not enabled:
            return 'missing' if not present else 'incompatible' if not compatible else 'disabled'
        stage = StageContext(self.services, config, authorization_request_factory)
        plugin = factory()
        try:
            plugin.register(stage)
            if fail_initialize:
                raise RuntimeError('synthetic initialization failure')
            plugin.initialize(stage)
        except Exception:
            plugin.shutdown(stage)
            return 'failed'
        for blueprint, options in stage.blueprints:
            self.app.register_blueprint(blueprint, **options)
        self.app.extensions.setdefault('test.permissions', set()).update(stage.permissions)
        self.app.extensions.setdefault('test.menus', []).extend(stage.menus)
        return 'enabled'


class PluginContractTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask('filer-v1-test')
        self.app.secret_key = 'synthetic-only'
        self.app.testing = True
        self.services = Services()
        self.read = SyntheticReadService()

    def activate(self, config=None, **options):
        config = {'read_adapter': self.read, 'protocol_version': 2} if config is None else config
        options.setdefault('authorization_request_factory', self.make_request)
        return FakeManager(self.app, self.services).activate(config=config, **options)

    @staticmethod
    def make_request(**kwargs):
        return AuthorizationRequest(**kwargs)

    def test_manifest_and_lifecycle_follow_public_api_v1(self):
        self.assertEqual(PLUGIN_MANIFEST, {'name': 'filer', 'version': '1.0.0',
                                          'entrypoint': 'filer_plugin:create_plugin',
                                          'api_min': '1.1.0', 'api_max': '1.1.0',
                                          'dependencies': []})
        from filer_plugin.manifest import core_manifest
        built = core_manifest(lambda **values: values)
        self.assertEqual({**built, 'dependencies': list(built['dependencies'])}, PLUGIN_MANIFEST)
        plugin = filer_plugin.create_plugin()
        self.assertTrue(all(callable(getattr(plugin, name)) for name in
                            ('register', 'initialize', 'shutdown')))

    def test_absent_disabled_and_incompatible_plugins_do_not_load_or_register(self):
        manager = FakeManager(self.app, self.services)
        called = []
        loader = lambda: called.append(True)
        self.assertEqual(manager.activate(present=False, factory=loader), 'missing')
        self.assertEqual(manager.activate(enabled=False, factory=loader), 'disabled')
        self.assertEqual(manager.activate(compatible=False, factory=loader), 'incompatible')
        self.assertEqual(called, [])
        self.assertEqual(len(list(self.app.url_map.iter_rules())), 1)

    def test_initialization_failure_discards_staged_registration(self):
        self.assertEqual(self.activate(fail_initialize=True), 'failed')
        self.assertEqual(len(list(self.app.url_map.iter_rules())), 1)
        self.assertFalse(self.app.extensions.get('test.permissions'))
        self.assertFalse(self.app.extensions.get('test.menus'))

    def test_registration_failure_discards_stage_without_application_changes(self):
        context = FailingMenuContext(self.services,
                                     {'read_adapter': self.read, 'protocol_version': 2},
                                     self.make_request)
        plugin = filer_plugin.create_plugin()
        with self.assertRaises(RuntimeError):
            plugin.register(context)
        self.assertEqual(len(list(self.app.url_map.iter_rules())), 1)
        self.assertEqual(self.app.extensions, {})

    def test_invalid_config_fails_before_staging_any_registration(self):
        for config in ({'protocol_version': 2}, {'read_adapter': self.read},
                       {'read_adapter': self.read, 'protocol_version': 1}, {'unexpected': True}):
            with self.subTest(config=config):
                context = StageContext(self.services, config, self.make_request)
                plugin = filer_plugin.create_plugin()
                with self.assertRaises(filer_plugin.FilerPluginError):
                    plugin.register(context)
                self.assertEqual((context.blueprints, context.menus, context.permissions), ([], [], []))

    def test_enabled_plugin_registers_only_read_permission_and_core_compatible_routes(self):
        self.assertEqual(self.activate(), 'enabled')
        self.assertEqual(self.app.extensions['test.permissions'], {'files:view'})
        self.assertEqual(self.app.extensions['test.menus'][0]['endpoint'], 'filer.files_index')
        routes = [rule.rule for rule in self.app.url_map.iter_rules() if rule.rule.startswith('/dashboard')]
        self.assertEqual(len(routes), 4)
        self.assertTrue(all('<hosting_id>' in route for route in routes))
        self.assertTrue(all(rule.methods <= {'GET', 'HEAD', 'OPTIONS'} for rule in self.app.url_map.iter_rules()
                            if rule.rule.startswith('/dashboard')))

    def test_superadmin_preview_and_download_use_core(self):
        self.activate()
        client = self.app.test_client()
        response = client.get(f'/dashboard/files/{HOST}')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'public.txt', response.data)
        response = client.get(f'/dashboard/files/{HOST}/content?path=public.txt')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b'approved synthetic content')
        self.assertEqual(self.services.requests[-1].permission, 'files:view')

    def test_authorization_is_host_specific_and_denial_fails_closed(self):
        self.services.current = Identity('client-1', OWNER, 'client')
        self.services.client = ClientContext(OWNER, OWNER)
        self.activate()
        client = self.app.test_client()
        self.assertEqual(client.get(f'/dashboard/client/files/{HOST}').status_code, 200)
        self.assertEqual(self.services.requests[-1].permission, 'files:view')
        self.assertEqual(self.services.requests[-1].hosting.hosting_id, HOST)
        self.assertEqual(client.get(f'/dashboard/client/files/{OTHER_HOST}').status_code, 403)
        self.services.denied = True
        self.assertEqual(client.get(f'/dashboard/client/files/{HOST}').status_code, 403)

    def test_delegation_is_revalidated(self):
        self.services.current = Identity('delegate-1', DELEGATE_ACCOUNT, 'client')
        self.services.client = ClientContext(OWNER, DELEGATE_ACCOUNT, True)
        self.activate()
        client = self.app.test_client()
        self.assertEqual(client.get(f'/dashboard/client/files/{HOST}').status_code, 200)
        self.services.delegation_active = False
        self.assertEqual(client.get(f'/dashboard/client/files/{HOST}').status_code, 403)

    def test_missing_adapter_shows_unavailable_after_core_authorization(self):
        self.assertEqual(FakeManager(self.app, self.services).activate(config={},
                                                                       authorization_request_factory=self.make_request), 'enabled')
        response = self.app.test_client().get(f'/dashboard/files/{HOST}')
        self.assertEqual(response.status_code, 503)
        self.assertIn('Nenhum ficheiro foi devolvido'.encode(), response.data)
        response = self.app.test_client().get(f'/dashboard/files/{HOST}/content?path=public.txt')
        self.assertEqual(response.status_code, 503)
        self.assertIn('Nenhum ficheiro foi devolvido'.encode(), response.data)

    def test_initialize_owns_service_lifecycle_and_shutdown_releases_adapter(self):
        closed = []

        class Adapter:
            def __call__(self, *args, **kwargs):
                return []
            def close(self):
                closed.append(True)

        context = StageContext(self.services, {'read_adapter': Adapter(), 'protocol_version': 2},
                               self.make_request)
        plugin = filer_plugin.create_plugin()
        plugin.register(context)
        self.assertFalse(plugin._read_slot.available)
        plugin.initialize(context)
        self.assertTrue(plugin._read_slot.available)
        plugin.shutdown(context)
        self.assertFalse(plugin._read_slot.available)
        self.assertEqual(closed, [True])

    def test_revalidation_after_read_prevents_response_after_revocation(self):
        self.services.current = Identity('client-1', OWNER, 'client')
        self.services.client = ClientContext(OWNER, OWNER)
        self.read.core = self.services
        original = self.read.execute

        def revoke_after_read(context, operation, path='', **args):
            result = original(context, operation, path, **args)
            if operation == 'read':
                self.services.denied = True
            return result

        self.read.execute = revoke_after_read
        self.activate()
        response = self.app.test_client().get(f'/dashboard/client/files/{HOST}/content?path=public.txt')
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b'approved synthetic content', response.data)

    def test_plugin_import_has_no_internal_plugin_or_filesystem_side_effect(self):
        package = Path(inspect.getfile(filer_plugin)).parent
        with (package / 'plugin.json').open(encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), PLUGIN_MANIFEST)
        forbidden = {'auth', 'clients', 'hosting', 'support', 'email_manager', 'sql_eler'}
        for filename in ('__init__.py', 'api.py', 'manifest.py', 'routes.py'):
            tree = ast.parse((package / filename).read_text(encoding='utf-8'))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split('.')[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split('.')[0])
            self.assertFalse(imported & forbidden, filename)
        for name in [name for name in sys.modules if name == 'filer_plugin' or name.startswith('filer_plugin.')]:
            sys.modules.pop(name, None)
        with patch('builtins.open', side_effect=AssertionError('opened file during import')), \
             patch('os.open', side_effect=AssertionError('opened file during import')):
            importlib.import_module('filer_plugin')

    def test_core_authorization_adapter_implements_narrow_file_api(self):
        authorization = CoreServicesFileAuthorization(self.services, self.make_request)
        self.assertIsInstance(authorization, CoreFileAPIv1)
        context = authorization.authorize_file_read(HOST, 'superadmin')
        self.assertEqual(context.actor, 'superadmin')
        self.assertEqual(authorization.revalidate_file_read(context), context)
        self.assertEqual(authorization.hosting_label(HOST), HOST)

    def test_package_routes_have_no_legacy_dashboard_imports(self):
        package = Path(inspect.getfile(filer_plugin)).parent
        for filename in ('__init__.py', 'api.py', 'manifest.py', 'routes.py'):
            tree = ast.parse((package / filename).read_text(encoding='utf-8'))
            names = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names.update(alias.name.split('.')[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names.add(node.module.split('.')[0])
            self.assertFalse(names & {'auth', 'clients', 'hosting', 'support', 'file_manager'}, filename)

    def test_legacy_facade_preserves_auth_csp_endpoint_names(self):
        from file_manager import bp
        app = Flask('legacy-filer-endpoints')
        app.register_blueprint(bp)
        self.assertIn('file_manager.admin_content', app.view_functions)
        self.assertIn('file_manager.client_content', app.view_functions)
        self.assertIn('file_manager.admin_files', app.view_functions)
        self.assertIn('file_manager.client_files', app.view_functions)


if __name__ == '__main__':
    unittest.main(verbosity=2)
