import unittest

from flask import Flask

from database_read_service import AuthorizedReadContext, DatabaseReadService
from lab_database_routes import create_lab_database_blueprint
from sql_read_adapter import FakeReadOnlySqlAdapter


class LabDatabaseRouteTests(unittest.TestCase):
    def setUp(self):
        self.allowed = True
        self.context = AuthorizedReadContext("actor", "account", "hosting", "database")
        adapter = FakeReadOnlySqlAdapter({"items": {
            "columns": [{"name": "id", "type": "INTEGER", "nullable": False}],
            "rows": [{"id": 1}, {"id": 2}],
        }})
        service = DatabaseReadService(adapter, lambda _ctx: self.allowed is True)
        self.app = Flask(__name__)
        self.app.config["FLAREBO_LAB"] = "1"
        bp = create_lab_database_blueprint(service, lambda: self.context, enabled=True)
        self.app.register_blueprint(bp, url_prefix="/lab/sql")
        self.client = self.app.test_client()

    def test_catalog_columns_rows(self):
        self.assertEqual(self.client.get("/lab/sql/tables").json["tables"], ["items"])
        self.assertEqual(self.client.get("/lab/sql/tables/items/columns").json["columns"][0]["name"], "id")
        self.assertEqual(self.client.get("/lab/sql/tables/items/rows?limit=1").json["rows"], [{"id": 1}])

    def test_invalid_context_and_rejection(self):
        self.app.config["FLAREBO_LAB"] = "0"
        self.assertEqual(self.client.get("/lab/sql/tables").status_code, 404)
        self.app.config["FLAREBO_LAB"] = "1"
        self.allowed = False
        self.assertEqual(self.client.get("/lab/sql/tables").status_code, 403)
        self.assertEqual(self.client.post("/lab/sql/tables").status_code, 405)

    def test_invalid_parameters_and_unknown_table(self):
        self.assertEqual(self.client.get("/lab/sql/tables/items/rows?sql=select").status_code, 400)
        self.assertEqual(self.client.get("/lab/sql/tables/nope/columns").status_code, 404)

    def test_unknown_query_arguments_rejected_on_all_endpoints(self):
        self.assertEqual(self.client.get("/lab/sql/tables?sql=select").status_code, 400)
        self.assertEqual(self.client.get("/lab/sql/tables/items/columns?foo=bar").status_code, 400)
        self.assertEqual(self.client.get("/lab/sql/tables/items/rows?limit=1").status_code, 200)

    def test_blueprint_requires_explicit_injection_and_opt_in(self):
        with self.assertRaises(ValueError):
            create_lab_database_blueprint(None, lambda: self.context, enabled=True)
        with self.assertRaises(ValueError):
            create_lab_database_blueprint(object(), lambda: self.context)


if __name__ == "__main__":
    unittest.main()
