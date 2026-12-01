"""Structural conformance tests for the public Core Plugin Manager v1 contract."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace

from flask import Flask, abort

from ticker_gateway import TickerConfig, TickerCoreV1Adapter, TickerPlugin, create_plugin


class CoreV1ContextFake:
    """Test double for public PluginContext methods; not a Core implementation."""
    def __init__(self, settings=None):
        self.app = Flask('ticker-core-contract-test')
        self.settings = settings
        self.permissions = []
        self.blueprints = []
        self.menus = []
        self.authenticated = True
        self.allowed = True
        self.services = SimpleNamespace(identity=SimpleNamespace(current_identity=lambda: None),
                                        audit=SimpleNamespace(emit=lambda *_args, **_kwargs: None,
                                                              emit_log=lambda *_args, **_kwargs: True),
                                        plugin_ports={})

    def add_permission(self, permission):
        self.permissions.append(permission)

    def add_blueprint(self, blueprint, **options):
        self.blueprints.append((blueprint.name, options))
        permission = options.get('permission')
        policies = options.get('policies', {})
        all_permissions = {value for value in policies.values() if isinstance(value, str)}
        for value in policies.values():
            if isinstance(value, dict): all_permissions.update(value.values())
        if permission: all_permissions.add(permission)
        for value in all_permissions: self.add_permission(value)

        @blueprint.before_request
        def core_permission_guard():
            if not self.authenticated:
                abort(401)
            if not self.allowed or (permission and permission not in self.permissions):
                abort(403)

        self.app.register_blueprint(blueprint)

    def add_menu_item(self, item):
        self.menus.append(dict(item))
        self.add_permission(item['permission'])


class CoreV1PluginContractTests(unittest.TestCase):
    def manifest(self):
        path = Path(__file__).parents[1] / 'ticker_gateway' / 'manifest.json'
        return json.loads(path.read_text(encoding='utf-8'))

    def test_manifest_matches_core_v1_shape_and_peers_are_optional(self):
        manifest = self.manifest()
        self.assertEqual(manifest['name'], 'ticker')
        self.assertEqual(manifest['version'], '1.4.8')
        self.assertEqual(manifest['entrypoint'], 'ticker_gateway:create_plugin')
        self.assertEqual(manifest['api_min'], '1.1.0')
        self.assertEqual(manifest['api_max'], '1.1.0')
        self.assertEqual(manifest['dependencies'], [])
        self.assertIn('ticker:view', manifest['permissions'])
        self.assertIn('ticker:create', manifest['permissions'])
        self.assertEqual(set(manifest['permissions']), {'ticker:view', 'ticker:create', 'ticker:reply', 'ticker:manage', 'ticker:admin'})
        self.assertTrue(manifest['configuration'])
        self.assertEqual(len(manifest['configuration']), len(manifest['configuration_schema']))
        self.assertEqual(manifest['resource_registry']['version'], 1)
        self.assertEqual(manifest['resource_registry']['types'][0]['id'], 'ticket')
        self.assertEqual(manifest['resource_registry']['types'][1]['id'], 'ticket_thread')
        self.assertEqual(manifest['resource_registry']['relations'][0]['id'],
                         'ticker.ticket.has_thread')
        self.assertNotIn('maily', manifest['dependencies'])
        self.assertNotIn('support', manifest['dependencies'])

    def test_core_lazy_factory_creates_inert_plugin_without_peers(self):
        adapter = create_plugin()
        self.assertIsInstance(adapter, TickerCoreV1Adapter)
        plugin = adapter.plugin
        self.assertIsInstance(plugin, TickerPlugin)
        self.assertFalse(plugin.status.enabled)
        self.assertFalse(plugin.status.workers_running)
        self.assertIsNone(plugin.support)
        self.assertIsNone(plugin.mail_service)

    def test_register_stages_core_guarded_route_permission_and_navigation(self):
        context = CoreV1ContextFake()
        adapter = create_plugin()
        plugin = adapter.plugin
        adapter.register(context)
        self.assertEqual(set(context.permissions), {'ticker:manage', 'ticker:view', 'ticker:create', 'ticker:reply', 'ticker:admin'})
        self.assertEqual([name for name, _options in context.blueprints], ['ticker_gateway', 'ticker_tickets'])
        ticket_policies = context.blueprints[1][1]['policies']
        self.assertEqual(ticket_policies['ticket_list'], {'GET': 'ticker:view'})
        self.assertEqual(ticket_policies['ticket_create'], {'POST': 'ticker:create'})
        self.assertEqual(ticket_policies['ticket_reply'], {'POST': 'ticker:reply'})
        self.assertEqual(ticket_policies['ticket_assign'], {'POST': 'ticker:manage'})
        self.assertEqual(ticket_policies['ticket_unassign'], {'POST': 'ticker:manage'})
        self.assertEqual(ticket_policies['triage_resolve'], {'POST': 'ticker:manage'})
        self.assertEqual({item['key'] for item in context.menus}, {'ticker.tickets'})
        # The Core PluginContext owns the before-request authorization guard.
        self.assertIn('/admin/ticker/status', {rule.rule for rule in context.app.url_map.iter_rules()})
        self.assertEqual(plugin.lifecycle_state, 'registered')
        self.assertTrue(plugin.status.routes_mounted)
        self.assertIs(plugin.audit_sink, context.services.audit)

    def test_status_route_is_limited_and_reports_disabled_state(self):
        context = CoreV1ContextFake()
        adapter = create_plugin()
        plugin = adapter.plugin
        adapter.register(context)
        response = context.app.test_client().get('/admin/ticker/status')
        self.assertEqual(response.status_code, 503)
        body = response.get_json()
        self.assertEqual(body['plugin'], 'ticker')
        self.assertEqual(body['state'], 'disabled')
        self.assertFalse(body['automatic_processing'])
        self.assertFalse(body['automatic_delivery'])
        self.assertFalse(body['ticket_storage_available'])
        self.assertEqual(body['resource_registry'], 'unavailable')
        self.assertFalse(body['workers_running'])

    def test_status_route_requires_core_authorization_and_has_no_mutating_method(self):
        context = CoreV1ContextFake()
        adapter = create_plugin()
        adapter.register(context)
        client = context.app.test_client()

        context.authenticated = False
        self.assertEqual(client.get('/admin/ticker/status').status_code, 401)
        context.authenticated = True
        context.allowed = False
        self.assertEqual(client.get('/admin/ticker/status').status_code, 403)
        context.allowed = True
        self.assertEqual(client.post('/admin/ticker/status').status_code, 405)

    def test_official_settings_view_is_used_and_workers_remain_disabled(self):
        class Settings:
            def get(self, key, default=None):
                return {'ticker.enabled': True}.get(key, default)
            def get_secret(self, key):
                return None
        context = CoreV1ContextFake(Settings())
        adapter = create_plugin()
        plugin = adapter.plugin
        adapter.register(context)
        adapter.initialize(context)
        self.assertEqual(plugin.lifecycle_state, 'initialized')
        self.assertEqual(plugin.config, TickerConfig(enabled=True))
        with self.assertRaises(ValueError):
            TickerConfig.from_mapping({'automatic_delivery': 'true'})
        with self.assertRaises(ValueError):
            TickerConfig.from_mapping({'workers_enabled': True})

    def test_host_scoped_storage_is_injected_and_migrated_by_lifecycle(self):
        class Storage:
            def __init__(self, path): self.path = path
            def connect(self):
                db = sqlite3.connect(self.path, isolation_level=None)
                db.row_factory = sqlite3.Row
                return db
        with tempfile.TemporaryDirectory() as root:
            context = CoreV1ContextFake()
            context.services.plugin_ports = {'core.plugin_storage': Storage(str(Path(root) / 'plugin.sqlite3'))}
            adapter = create_plugin()
            plugin = adapter.plugin
            adapter.register(context)
            self.assertIsNotNone(plugin.ticket_service)
            self.assertIs(plugin.ticket_service.audit_sink, context.services.audit)
            adapter.initialize(context)
            db = plugin.ticket_repository._connect()
            try:
                self.assertEqual(db.execute('SELECT version FROM ticker_schema_migrations ORDER BY version DESC').fetchone()[0], 4)
                self.assertIsNone(plugin.ticket_repository.path)
            finally:
                db.close()

    def test_settings_secret_is_read_only_from_official_secret_view(self):
        class Settings:
            def get(self, key, default=None):
                values = {'ticker.enabled': True, 'ticker.smtp.host': 'smtp.example.test',
                          'ticker.smtp.username': 'ticker', 'ticker.smtp.sender': 'support@example.test'}
                return values.get(key, default)
            def get_secret(self, key):
                return 'synthetic-config-secret' if key == 'ticker.smtp.password' else None
        config = TickerConfig.from_settings(Settings())
        self.assertTrue(config.enabled)
        self.assertEqual(config.smtp.sender, 'support@example.test')
        self.assertNotIn('synthetic-config-secret', repr(config))
        with self.assertRaisesRegex(ValueError, 'secret_unavailable'):
            TickerConfig.from_settings(type('NoSecret', (), {
                'get': lambda self, key, default=None: {'ticker.smtp.host':'smtp.example.test'}.get(key, default),
                'get_secret': lambda self, key: None,
            })())

    def test_shutdown_is_idempotent_and_starts_no_workers(self):
        context = CoreV1ContextFake()
        adapter = create_plugin()
        plugin = adapter.plugin
        adapter.register(context)
        adapter.initialize(context)
        adapter.shutdown(context)
        adapter.shutdown(context)
        self.assertEqual(plugin.lifecycle_state, 'stopped')
        self.assertFalse(plugin.status.workers_running)


if __name__ == '__main__':
    unittest.main()
