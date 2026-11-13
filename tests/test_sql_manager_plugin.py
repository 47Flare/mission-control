import unittest
import importlib.util
from types import SimpleNamespace

from flare_sql_manager import create_plugin

if importlib.util.find_spec("flask"):
    from flask import Flask


class FakeAdapter:
    def __init__(self):
        self.deleted = []

    def list_databases(self):
        return [{"name": "demo"}]

    def create_database(self, name):
        return {"name": name}

    def delete_database(self, name):
        self.deleted.append(name)


class FakeContext:
    def __init__(self, port=None):
        self.services = SimpleNamespace(plugin_ports={"sql-manager.sql": port} if port else {})
        self.policies = None
        self.menu = None

    def add_blueprint(self, blueprint, **options):
        self.policies = options["policies"]
        app.register_blueprint(blueprint)

    def add_menu_item(self, item):
        self.menu = item


class SqlManagerPluginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not importlib.util.find_spec("flask"):
            raise unittest.SkipTest("Flask dependency is not installed in this runtime")

    def setUp(self):
        global app
        app = Flask(__name__)
        app.testing = True

    def test_plugin_registers_explicit_policies_and_pt_en_menu(self):
        context = FakeContext(FakeAdapter())
        create_plugin().register(context)
        self.assertEqual(context.policies["delete_database"], {"POST": "sql-manager:delete"})
        self.assertEqual(set(context.menu["label"]), {"pt", "en"})
        self.assertEqual(app.test_client().get("/sql-manager").json["databases"][0]["name"], "demo")

    def test_missing_host_port_fails_closed(self):
        create_plugin().register(FakeContext())
        response = app.test_client().post("/sql-manager/databases", json={"name": "safe_db"})
        self.assertEqual(response.status_code, 503)

    def test_delete_requires_exact_name_confirmation(self):
        adapter = FakeAdapter()
        create_plugin().register(FakeContext(adapter))
        client = app.test_client()
        denied = client.post("/sql-manager/databases/delete", json={"name": "demo", "confirm_name": "other"})
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(adapter.deleted, [])
        accepted = client.post("/sql-manager/databases/delete", json={"name": "demo", "confirm_name": "demo"})
        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(adapter.deleted, ["demo"])


if __name__ == "__main__":
    unittest.main()
