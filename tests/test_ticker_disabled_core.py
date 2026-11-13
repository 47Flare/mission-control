import unittest
from flask import Flask

from ticker_gateway import create_plugin


class Services:
    identity = None
    authorization = None
    audit = None
    secrets = None
    client_context = None
    plugin_ports = {}


class Context:
    config = {}
    services = Services()
    def __init__(self):
        self.app = Flask(__name__)
        self.app.add_url_rule('/core/health', 'health', lambda: {'status':'ok'})
        self.permissions = []
        self.menus = []
    def add_blueprint(self, blueprint, **options): self.app.register_blueprint(blueprint)
    def add_permission(self, permission): self.permissions.append(permission)
    def add_menu_item(self, item): self.menus.append(item)


class DisabledCoreTests(unittest.TestCase):
    def test_ticker_absent_or_disabled_keeps_core_health_and_no_ticket_routes(self):
        context = Context()
        self.assertIn('/core/health', {rule.rule for rule in context.app.url_map.iter_rules()})
        adapter = create_plugin()
        adapter.register(context)
        adapter.initialize(context)
        client = context.app.test_client()
        self.assertEqual(client.get('/core/health').status_code, 200)
        self.assertEqual(client.get('/ticker/').status_code, 404)
        self.assertEqual(client.get('/admin/ticker/status').status_code, 503)
        adapter.shutdown(context)
        self.assertEqual(client.get('/core/health').status_code, 200)


if __name__ == '__main__': unittest.main()
