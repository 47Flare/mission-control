import json
from pathlib import Path
import shutil
import tempfile
import unittest

from core.app import create_core_app
from core.contracts import (AuthorizationDecision, ClientContext, Identity,
                            PluginManifest)
from core.csrf import SessionCSRF
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource
from core.resource_registry import SQLiteResourceRegistry
from flare_sql_manager import create_plugin


ROOT = Path(__file__).resolve().parents[1]


class IdentityStub:
    def __init__(self):
        self.account = "account-a"
        self.authenticated = True

    def current_identity(self):
        if not self.authenticated:
            return None
        return Identity("test-user", self.account, "client")


class AuthorizationStub:
    def __init__(self):
        self.allowed = {"sql-manager:view", "sql-manager:manage", "sql-manager:delete"}

    def authorize(self, request):
        return AuthorizationDecision(request.permission in self.allowed)


class FakeAudit:
    def __init__(self):
        self.events = []
        self.fail = False

    def emit(self, event, fields):
        if self.fail:
            raise RuntimeError("synthetic audit backend unavailable")
        self.events.append((event, dict(fields)))


class FakeAdapter:
    def __init__(self, server_id, databases):
        self.server_id = server_id
        self.databases = databases

    def list_databases(self):
        return [dict(name=name, server_id=self.server_id,
                     bytes_used=0, usage_measurable=True)
                for name in sorted(self.databases)]

    def create_database(self, name):
        if name in self.databases:
            raise ValueError("database_already_exists")
        self.databases.add(name)
        return {"name": name, "server_id": self.server_id,
                "bytes_used": 0, "usage_measurable": True}

    def delete_database(self, name, *, confirm_name):
        if confirm_name != name or name not in self.databases:
            raise ValueError("database_not_authorized")
        self.databases.remove(name)


class AdapterProvider:
    def __init__(self):
        self.adapters = {
            "account-a": FakeAdapter("server-a", {"acctadb_demo"}),
            "account-b": FakeAdapter("server-b", {"acctbdb_demo"}),
        }

    def for_account(self, account_id):
        return self.adapters[account_id]


class SqlManagerCoreIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(tempfile.mkdtemp(prefix="sql-manager-registry-", dir=ROOT))
        self.identity = IdentityStub()
        self.authorization = AuthorizationStub()
        self.authorization.allowed = {"sql-manager:view"}
        self.audit = FakeAudit()
        self.provider = AdapterProvider()
        self.server_rows = {
            "account-a": [{"id": "server-a", "account_id": "account-a", "name": "SQL A"}],
            "account-b": [{"id": "server-b", "account_id": "account-b", "name": "SQL B"}],
        }
        self.service_owners = {
            ("account-a", "sql-manager.sql"): "sql-manager",
            ("account-b", "sql-manager.sql"): "sql-manager",
        }
        self.registry_store = SQLiteResourceRegistry(
            self.temp / "registry.sqlite3",
            service_is_active=self.service_is_active,
            services_for_account=lambda _account: (),
            core_servers_for_account=lambda account: self.server_rows.get(account, ()),
        )
        self.registry_store.initialize_schema()
        self.registry_store.synchronize_lifecycle({"core": True, "sql-manager": True})
        raw_manifest = json.loads((ROOT / "flare_sql_manager" / "manifest.json").read_text(encoding="utf-8"))
        self.manifest = manifest_from_mapping(raw_manifest)
        self.source = PluginSource(
            self.manifest, create_plugin,
            port_keys=("sql-manager.sql",),
            resource_read_types=("database",),
        )
        self.services = type("Services", (), {})()
        self.services.identity = self.identity
        self.services.authorization = self.authorization
        self.services.audit = self.audit
        self.services.client_context = lambda: ClientContext(self.identity.account, self.identity.account)
        self.services.hosting_context = None
        self.services.secrets = None
        self.services.plugin_ports = {"sql-manager.sql": self.provider}
        self.services.resource_registry = self.registry_store
        self.csrf = SessionCSRF()

    def tearDown(self):
        shutil.rmtree(self.temp)

    def service_is_active(self, account, service, plugin):
        if (service == "core.server_inventory" and plugin == "core"
                and self.server_rows.get(account)):
            return True
        return self.service_owners.get((account, service)) == plugin

    def create_app(self, enabled=True):
        return create_core_app(
            secret_key="sql-manager-synthetic-test-session-key-only",
            services=self.services,
            sources=(self.source,),
            trusted_plugins={"sql-manager"},
            enabled_plugins={"sql-manager"} if enabled else set(),
            csrf_protector=self.csrf,
        )

    def client_with_csrf(self, app):
        client = app.test_client()
        with client.session_transaction() as session:
            session["_core_csrf_token"] = "synthetic-csrf-token-long-enough-for-test"
        return client, "synthetic-csrf-token-long-enough-for-test"

    def test_core_enforces_authz_csrf_and_allowed_operations(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.assertEqual(client.get("/sql-manager").status_code, 200)
        self.assertEqual(client.post("/sql-manager/databases", json={"name": "acctadb_new"}).status_code, 400)
        denied = client.post("/sql-manager/databases", json={"name": "acctadb_new"},
                             headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 403)
        self.authorization.allowed.add("sql-manager:manage")
        created = client.post("/sql-manager/databases", json={"name": "acctadb_new"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201, created.get_json())
        self.assertTrue(created.json["id"].startswith("res_"))
        listing_response = client.get("/sql-manager")
        listed = listing_response.json["databases"]
        self.assertEqual({item["name"] for item in listed}, {"acctadb_demo", "acctadb_new"},
                         listing_response.get_data(as_text=True))
        audit_text = repr(self.audit.events).lower()
        self.assertNotIn("password", audit_text)
        self.assertNotIn("synthetic-only", audit_text)

    def test_audit_unavailable_blocks_mutation(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        self.audit.fail = True
        response = client.post("/sql-manager/databases", json={"name": "acctadb_noaudit"},
                               headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("acctadb_noaudit", self.provider.adapters["account-a"].databases)

    def test_registry_isolates_accounts_and_resource_ids(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        created = client.post("/sql-manager/databases", json={"name": "acctadb_private"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201)
        foreign_id = created.json["id"]
        self.identity.account = "account-b"
        listing_response = client.get("/sql-manager")
        visible_b = listing_response.json["databases"]
        self.assertEqual({item["name"] for item in visible_b}, {"acctbdb_demo"}, listing_response.get_data(as_text=True))
        denied = client.post("/sql-manager/databases/delete",
                             json={"resource_id": foreign_id, "confirm_name": "acctadb_private"},
                             headers={"X-CSRF-Token": token})
        self.assertNotEqual(denied.status_code, 200)
        self.assertIn("acctadb_private", self.provider.adapters["account-a"].databases)

    def test_registry_marks_out_of_band_database_removal_stale(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        created = client.post("/sql-manager/databases", json={"name": "acctadb_gone"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201)
        self.provider.adapters["account-a"].databases.remove("acctadb_gone")
        listed = client.get("/sql-manager").json["databases"]
        self.assertNotIn("acctadb_gone", {item["name"] for item in listed})
        self.assertNotIn(created.json["id"], {item["id"] for item in listed})

    def test_delete_requires_exact_confirmation_and_invalidates_resource(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.update({"sql-manager:manage", "sql-manager:delete"})
        created = client.post("/sql-manager/databases", json={"name": "acctadb_delete"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201)
        resource_id = created.json["id"]
        denied = client.post("/sql-manager/databases/delete",
                             json={"resource_id": resource_id, "confirm_name": "wrong"},
                             headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 400)
        self.assertIn("acctadb_delete", self.provider.adapters["account-a"].databases)
        deleted = client.post("/sql-manager/databases/delete",
                              json={"resource_id": resource_id, "confirm_name": "acctadb_delete"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(deleted.status_code, 200, deleted.get_json())
        self.assertNotIn("acctadb_delete", self.provider.adapters["account-a"].databases)

    def test_unauthenticated_and_permission_denial(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.identity.authenticated = False
        self.assertEqual(client.get("/sql-manager").status_code, 401)
        self.identity.authenticated = True
        self.authorization.allowed.clear()
        self.assertEqual(client.get("/sql-manager").status_code, 403)
        self.assertEqual(client.post("/sql-manager/databases", json={"name": "acctadb_x"},
                                     headers={"X-CSRF-Token": token}).status_code, 403)

    def test_missing_port_and_disabled_plugin_fail_closed(self):
        self.services.plugin_ports = {}
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.assertEqual(client.get("/sql-manager").status_code, 503)
        self.services.plugin_ports = {"sql-manager.sql": self.provider}
        app_disabled = self.create_app(enabled=False)
        self.assertEqual(app_disabled.test_client().get("/sql-manager").status_code, 404)

    def test_registry_scope_must_be_host_approved(self):
        source_without_scope = PluginSource(
            self.manifest, create_plugin, port_keys=("sql-manager.sql",))
        app = create_core_app(
            secret_key="sql-manager-synthetic-test-session-key-only",
            services=self.services, sources=(source_without_scope,),
            trusted_plugins={"sql-manager"}, enabled_plugins={"sql-manager"},
            csrf_protector=self.csrf,
        )
        response = app.test_client().get("/sql-manager")
        self.assertEqual(response.status_code, 503)


if __name__ == "__main__":
    unittest.main()
