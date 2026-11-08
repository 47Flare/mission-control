"""Structural conformance tests for the public Core Plugin Manager v1 contract."""
import json
from pathlib import Path
import unittest

from flask import Flask

from ticker_gateway import TickerConfig, TickerPlugin, create_plugin


class CoreV1ContextFake:
    """Test double for public PluginContext methods; not a Core implementation."""
    def __init__(self, config=None):
        self.app = Flask('ticker-core-contract-test')
        self.config = config or {}
        self.permissions = []
        self.blueprints = []
        self.menus = []

    def add_permission(self, permission):
        self.permissions.append(permission)

    def add_blueprint(self, blueprint, **options):
        self.blueprints.append((blueprint.name, options))
        self.app.register_blueprint(blueprint, **options)

    def add_menu_item(self, item):
        self.menus.append(dict(item))


class CoreV1PluginContractTests(unittest.TestCase):
    def manifest(self):
        path = Path(__file__).parents[1] / 'ticker_gateway' / 'manifest.json'
        return json.loads(path.read_text(encoding='utf-8'))

    def test_manifest_matches_core_v1_shape_and_peers_are_optional(self):
        manifest = self.manifest()
        self.assertEqual(set(manifest), {'name', 'version', 'api_min', 'api_max', 'dependencies'})
        self.assertEqual(manifest, {
            'name': 'ticker', 'version': '1.0.0',
            'api_min': '1.0.0', 'api_max': '1.0.0', 'dependencies': [],
        })
        self.assertNotIn('maily', manifest['dependencies'])
        self.assertNotIn('support', manifest['dependencies'])

    def test_core_lazy_factory_creates_inert_plugin_without_peers(self):
        plugin = create_plugin()
        self.assertIsInstance(plugin, TickerPlugin)
        self.assertFalse(plugin.status.enabled)
        self.assertFalse(plugin.status.workers_running)
        self.assertIsNone(plugin.support)
        self.assertIsNone(plugin.mail_service)

    def test_register_stages_core_guarded_route_permission_and_navigation(self):
        context = CoreV1ContextFake()
        plugin = TickerPlugin()
        plugin.register(context)
        self.assertEqual(context.permissions, ['ticker.manage'])
        self.assertEqual(context.blueprints, [
            ('ticker_gateway', {'permission': 'ticker.manage'}),
        ])
        self.assertEqual(context.menus, [{
            'id': 'ticker.email_gateway', 'label': 'Email Gateway',
            'endpoint': 'ticker_gateway.status', 'permission': 'ticker.manage',
        }])
        # The Core PluginContext owns the before-request authorization guard.
        self.assertIn('/admin/ticker/status', {rule.rule for rule in context.app.url_map.iter_rules()})
        self.assertEqual(plugin.lifecycle_state, 'registered')
        self.assertTrue(plugin.status.routes_mounted)

    def test_status_route_is_limited_and_reports_disabled_state(self):
        context = CoreV1ContextFake()
        plugin = TickerPlugin()
        plugin.register(context)
        response = context.app.test_client().get('/admin/ticker/status')
        self.assertEqual(response.status_code, 503)
        body = response.get_json()
        self.assertEqual(body['plugin'], 'ticker')
        self.assertEqual(body['state'], 'disabled')
        self.assertFalse(body['automatic_processing'])
        self.assertFalse(body['automatic_delivery'])
        self.assertFalse(body['workers_running'])

    def test_namespaced_core_config_is_strict_and_worker_cannot_start(self):
        context = CoreV1ContextFake({'enabled': True, 'automatic_processing': False})
        plugin = TickerPlugin()
        plugin.register(context)
        plugin.initialize(context)
        self.assertEqual(plugin.lifecycle_state, 'initialized')
        self.assertEqual(plugin.config, TickerConfig(enabled=True))
        with self.assertRaises(ValueError):
            TickerConfig.from_mapping({'automatic_delivery': 'true'})
        with self.assertRaises(ValueError):
            TickerConfig.from_mapping({'workers_enabled': True})

    def test_shutdown_is_idempotent_and_starts_no_workers(self):
        context = CoreV1ContextFake()
        plugin = TickerPlugin()
        plugin.register(context)
        plugin.initialize(context)
        plugin.shutdown(context)
        plugin.shutdown(context)
        self.assertEqual(plugin.lifecycle_state, 'stopped')
        self.assertFalse(plugin.status.workers_running)


if __name__ == '__main__':
    unittest.main()
