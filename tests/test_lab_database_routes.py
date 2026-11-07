import unittest
from pathlib import Path

from flask import Flask

from database_read_service import AuthorizedReadContext, DatabaseReadService
from lab_database_routes import create_lab_database_blueprint
from sql_read_adapter import FakeReadOnlySqlAdapter, SqlReadError


class LabDatabaseRouteTests(unittest.TestCase):
    def setUp(self):
        self.delegate_active = True
        self.owner_actor = "owner"
        self.authorized_account = "account"
        self.authorized_hosting = "hosting"
        self.context = AuthorizedReadContext("delegate", "account", "hosting", "database")
        adapter = FakeReadOnlySqlAdapter({"items": {
            "columns": [
                {"name": "id", "type": "INTEGER", "nullable": False},
                {"name": "payload", "type": "TEXT", "nullable": True},
            ],
            "rows": [
                {"id": 1, "payload": None},
                {"id": 2, "payload": "<img src=x onerror=alert(1)>"},
            ],
        }, "other": {
            "columns": [{"name": "label", "type": "TEXT", "nullable": True}],
            "rows": [{"label": "synthetic"}],
        }})
        service = DatabaseReadService(
            adapter,
            self.authorize,
        )
        self.app = Flask(__name__)
        self.app.config["FLAREBO_LAB"] = "1"
        bp = create_lab_database_blueprint(service, lambda: self.context, enabled=True)
        self.app.register_blueprint(bp, url_prefix="/lab/sql")
        self.client = self.app.test_client()

    def authorize(self, context):
        same_resource = (
            context.account_id == self.authorized_account
            and context.hosting_id == self.authorized_hosting
            and context.resource_id == "database"
        )
        return same_resource and (
            context.actor_id == self.owner_actor
            or (context.actor_id == "delegate" and self.delegate_active)
        )

    def test_catalog_columns_rows(self):
        self.assertEqual(self.client.get("/lab/sql/tables").json["tables"], ["items", "other"])
        self.assertEqual(self.client.get("/lab/sql/tables/items/columns").json["columns"][0]["name"], "id")
        self.assertEqual(self.client.get("/lab/sql/tables/items/rows?limit=1").json["rows"], [
            {"id": 1, "payload": None},
        ])

    def test_browser_renders_synthetic_navigation_and_metadata(self):
        response = self.client.get("/lab/sql/")
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("apenas dados sintéticos", page)
        self.assertIn('data-table="items"', page)
        self.assertIn('data-table="other"', page)
        self.assertIn("lab_database_browser.js", page)
        self.assertNotIn("account_id", page)
        self.assertNotIn("hosting_id", page)
        with self.client.get("/lab/sql/assets/lab_database_browser.js") as asset:
            self.assertEqual(asset.status_code, 200)
            self.assertIn("URLSearchParams", asset.get_data(as_text=True))

    def test_browser_supports_bounded_forward_and_backward_pagination(self):
        self.assertEqual(self.client.get("/lab/sql/").status_code, 200)
        columns = self.client.get("/lab/sql/tables/items/columns")
        self.assertEqual(columns.status_code, 200)
        self.assertEqual(columns.json["columns"][0]["name"], "id")
        first = self.client.get("/lab/sql/tables/items/rows?offset=0&limit=1")
        second = self.client.get("/lab/sql/tables/items/rows?offset=1&limit=1")
        previous = self.client.get("/lab/sql/tables/items/rows?offset=0&limit=1")
        self.assertEqual(first.json["rows"], [{"id": 1, "payload": None}])
        self.assertEqual(second.json["rows"], [{"id": 2, "payload": "<img src=x onerror=alert(1)>"}])
        self.assertEqual(previous.json["rows"], first.json["rows"])
        self.assertNotEqual(first.json["rows"], second.json["rows"])

    def test_untrusted_cell_content_is_rendered_as_text_by_browser_client(self):
        page = self.client.get("/lab/sql/").get_data(as_text=True)
        self.assertNotIn("<img src=x onerror=alert(1)>", page)
        script = Path(__file__).resolve().parents[1] / "static" / "lab_database_browser.js"
        client_code = script.read_text(encoding="utf-8")
        self.assertIn("cell.textContent", client_code)
        self.assertNotIn("innerHTML", client_code)
        self.assertNotIn("insertAdjacentHTML", client_code)
        rows = self.client.get("/lab/sql/tables/items/rows?offset=1&limit=1")
        self.assertEqual(rows.json["rows"][0]["payload"], "<img src=x onerror=alert(1)>")

    def test_denial_and_revocation_between_browser_requests(self):
        self.assertEqual(self.client.get("/lab/sql/").status_code, 200)
        self.delegate_active = False
        denied = self.client.get("/lab/sql/tables/items/rows?limit=1")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json, {"error": "forbidden"})

    def test_hosting_transfer_invalidates_existing_browser_context(self):
        self.assertEqual(self.client.get("/lab/sql/").status_code, 200)
        self.authorized_hosting = "hosting-transferred"
        denied = self.client.get("/lab/sql/tables")
        self.assertEqual(denied.status_code, 403)

    def test_owner_and_explicit_delegate_can_use_the_synthetic_browser(self):
        self.assertEqual(self.client.get("/lab/sql/tables").status_code, 200)
        self.context = AuthorizedReadContext("owner", "account", "hosting", "database")
        self.assertEqual(self.client.get("/lab/sql/tables").status_code, 200)

    def test_other_account_is_denied(self):
        self.context = AuthorizedReadContext("delegate", "other-account", "hosting", "database")
        response = self.client.get("/lab/sql/tables")
        self.assertEqual(response.status_code, 403)

    def test_browser_requires_authenticated_injected_context(self):
        app = Flask(__name__)
        app.config["FLAREBO_LAB"] = "1"
        service = DatabaseReadService(FakeReadOnlySqlAdapter({"items": {
            "columns": [{"name": "id", "type": "INTEGER"}], "rows": [{"id": 1}],
        }}), lambda _ctx: True)
        app.register_blueprint(
            create_lab_database_blueprint(service, lambda: None, enabled=True),
            url_prefix="/lab/sql",
        )
        self.assertEqual(app.test_client().get("/lab/sql/").status_code, 401)

    def test_provider_failure_is_controlled_in_browser_and_api(self):
        class BrokenAdapter:
            def list_tables(self):
                raise SqlReadError("private provider diagnostic")

        app = Flask(__name__)
        app.config["FLAREBO_LAB"] = "1"
        service = DatabaseReadService(BrokenAdapter(), lambda _ctx: True)
        app.register_blueprint(
            create_lab_database_blueprint(service, lambda: self.context, enabled=True),
            url_prefix="/lab/sql",
        )
        response = app.test_client().get("/lab/sql/")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json, {"error": "laboratory provider unavailable"})
        self.assertNotIn("private provider diagnostic", response.get_data(as_text=True))

    def test_invalid_user_parameters_are_rejected_and_context_is_not_client_selectable(self):
        self.assertEqual(self.client.get("/lab/sql/tables?sql=SELECT").status_code, 400)
        self.assertEqual(self.client.get("/lab/sql/tables?account_id=other").status_code, 400)
        self.assertEqual(self.client.get("/lab/sql/?hosting_id=other").status_code, 400)
        self.assertEqual(self.client.get("/lab/sql/tables/items/rows?limit=999999").status_code, 400)

    def test_import_does_not_register_laboratory_routes_automatically(self):
        app = Flask("unregistered-lab")
        self.assertFalse(any(rule.rule.startswith("/lab/sql") for rule in app.url_map.iter_rules()))
        auth_source = Path(__file__).resolve().parents[1] / "auth.py"
        self.assertNotIn("lab_database_routes", auth_source.read_text(encoding="utf-8"))
        self.assertEqual(self.client.get("/lab/sql/").status_code, 200)

    def test_invalid_context_and_rejection(self):
        self.app.config["FLAREBO_LAB"] = "0"
        self.assertEqual(self.client.get("/lab/sql/tables").status_code, 404)
        self.assertEqual(self.client.get("/lab/sql/").status_code, 404)
        self.assertEqual(self.client.get("/lab/sql/assets/lab_database_browser.js").status_code, 404)
        self.app.config["FLAREBO_LAB"] = "1"
        self.delegate_active = False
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
