import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from core.app import create_core_app
from core.contracts import (AuthorizationDecision, ClientContext, Identity,
                            PluginManifest)
from core.csrf import SessionCSRF
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource
from core.resource_registry import SQLiteResourceRegistry
from flare_sql_manager.registry import DatabaseRegistry
from flare_sql_manager.mariadb import MariaDBConfig
from flare_sql_manager.errors import MariaDBError
from flare_sql_manager.customer_storage import (assigned_storage_bytes,
                                                record_database_measurement,
                                                record_unavailable)
from flare_sql_manager import create_plugin


ROOT = Path(__file__).resolve().parents[1]


class IdentityStub:
    def __init__(self):
        self.account = "account-a"
        self.authenticated = True
        self.role = "client"

    def current_identity(self):
        if not self.authenticated:
            return None
        return Identity("test-user", self.account, self.role)


class AuthorizationStub:
    def __init__(self):
        self.allowed = {"sql-manager:view", "sql-manager:manage", "sql-manager:delete", "admin:accounts:view"}

    def authorize(self, request):
        return AuthorizationDecision(request.permission in self.allowed)


class FakeAudit:
    def __init__(self):
        self.events = []
        self.fail = False

    def emit(self, event, fields, *, context=None):
        if self.fail:
            raise RuntimeError("synthetic audit backend unavailable")
        self.events.append((event, dict(fields), context))

    def emit_plugin_event(self, *, event, result, category, severity,
                          reason_code=None, metadata_json="{}", **_fields):
        """Exercise the durable Core sink contract, not its reduced legacy shim."""
        if self.fail:
            raise RuntimeError("synthetic audit backend unavailable")
        fields = {"category": category, "result": result, "severity": severity,
                  "metadata": json.loads(metadata_json)}
        if reason_code is not None:
            fields["reason_code"] = reason_code
        self.events.append((event, fields, None))


class FakeEntitlements:
    def __init__(self, limits):
        self.limits = limits
        self.calls = []

    def limits_for_service(self, service_key, *, permission, context=None):
        self.calls.append((service_key, permission, context))
        return dict(self.limits)


class FakeAccountDirectory:
    def for_plugin(self, _plugin_id, _permissions=()):
        return self

    def list_active(self):
        return ({"id": "account-a", "name": "Synthetic A"},
                {"id": "account-b", "name": "Synthetic B"})


class FakeResourceAuthorization:
    def __init__(self):
        self.owners = {}
        self.grants = {}
        self.calls = []
        self.revoked = []
        self.allowed = {"view"}
        self.revalidation_count = 0
        self.fail_revalidation_at = None

    def authorize(self, *, account_id, service_key, resource_type, resource_id,
                  operation, ttl_seconds):
        self.calls.append((account_id, resource_id, operation))
        if (service_key != "sql-manager.sql" or resource_type != "database"
                or self.owners.get(resource_id) != account_id or ttl_seconds != 60
                or operation not in self.allowed):
            raise PermissionError("admin_authorization_denied")
        permission = {"view": "sql-manager:view", "manage": "sql-manager:manage",
                      "delete": "sql-manager:delete"}.get(operation)
        if permission is None:
            raise PermissionError("operation_not_approved")
        reference = "R" * 48
        self.grants[reference] = (resource_id, operation)
        return SimpleNamespace(authorization_ref=reference, operation=operation,
                               permission=permission)

    def revalidate(self, reference, *, operation, resource_id):
        self.revalidation_count += 1
        if self.revalidation_count == self.fail_revalidation_at:
            return False
        return self.grants.get(reference) == (resource_id, operation)

    def revoke(self, reference):
        self.revoked.append(reference)
        self.grants.pop(reference, None)
        return True


class FakeAdapter:
    def __init__(self, server_id, databases):
        self.server_id = server_id
        self.databases = databases
        self.list_database_calls = 0
        self.users = {}
        self.list_user_calls = 0
        self.db_privileges = {}
        self.config = MariaDBConfig(
            server_id=server_id, host="db.synthetic.invalid", port=3306,
            username="sql_manager", password="fake",
            ca_file="C:/lab/ca.pem", database_prefix="acctadb_" if server_id != "server-b" else "acctbdb_",
            sql_user_prefix="acctausr_", max_databases=8, max_sql_users=8)

    def list_databases(self):
        self.list_database_calls += 1
        return [dict(name=name, server_id=self.server_id,
                     bytes_used=0, table_count=2, usage_measurable=True)
                for name in sorted(self.databases)]

    def get_database_metadata(self, name):
        if name not in self.databases:
            raise ValueError("database_not_found")
        return {"name": name, "server_id": self.server_id,
                "table_count": 2, "bytes_used": 1536,
                "usage_measurable": True}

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

    def list_sql_users(self):
        self.list_user_calls += 1
        return [{"username": username, "host": "localhost"}
                for username in sorted(self.users)]

    def create_sql_user(self, username, password):
        self.users[username] = password
        return {"username": username, "host": "localhost", "status": "created"}

    def rotate_sql_password(self, username, password):
        self.users[username] = password
        return {"username": username, "host": "localhost", "status": "password_rotated"}

    def delete_sql_user(self, username):
        self.users.pop(username, None)
        return {"username": username, "status": "deleted"}

    def grant_database_access(self, username, database, privileges):
        return {"username": username, "database": database, "privileges": list(privileges)}

    def set_database_privileges(self, username, database, privileges):
        return self.grant_database_access(username, database, privileges)

    def revoke_database_access(self, username, database):
        return {"username": username, "database": database, "privileges": []}

    def get_sql_user_privileges(self, username, database):
        return {"username": username, "database": database,
                "privileges": self.db_privileges.get(username, ["SELECT"])}

    def test_connection(self):
        return {"status": "ok", "server_id": self.server_id}


class AdapterProvider:
    def __init__(self):
        self.adapters = {
            "account-a": FakeAdapter("server-a", {"acctadb_demo"}),
            "account-b": FakeAdapter("server-b", {"acctbdb_demo"}),
        }
        self.adapters["account-a"].users["acctausr_reader"] = "synthetic-only"
        self.adapters["account-b"].users["acctausr_reader_b"] = "synthetic-only"
        self.gateway_ready = False
        self.gateway_checks = []

    def for_account(self, account_id):
        return self.adapters[account_id]

    def server_ids_for_account(self, account_id):
        adapter = self.adapters.get(account_id)
        return [adapter.server_id] if adapter is not None else []

    def for_server(self, account_id, server_id):
        adapter = self.adapters.get(account_id)
        if adapter is None or adapter.server_id != server_id:
            raise ValueError("server_not_authorized")
        return adapter

    def application_gateway_target_ready(self, *, target_id, account_id, server_id,
                                         resource_id, permission="sql-manager:view"):
        self.gateway_checks.append((target_id, account_id, server_id, resource_id, permission))
        return self.gateway_ready is True


class FakeCustomerStoragePort:
    def __init__(self):
        self.calls = []
        self.fail = False

    def record(self, *, resource_id, usage_bytes, assigned_bytes=None,
               state="measured", measured_at=None):
        if self.fail:
            raise RuntimeError("synthetic storage provider failure")
        self.calls.append({"resource_id": resource_id,
                           "usage_bytes": usage_bytes,
                           "assigned_bytes": assigned_bytes,
                           "state": state,
                           "measured_at": measured_at})
        return {"status": "recorded", "state": state}


class SqlManagerPreferenceStaticTests(unittest.TestCase):
    def test_sql_manager_uses_core_preference_translator_for_dynamic_messages(self):
        source = (ROOT / "flare_sql_manager/static/sql_manager.js").read_text(encoding="utf-8")
        self.assertIn("window.AtlasPreferences.translate", source)
        self.assertNotIn("localStorage", source)


class SqlManagerCoreIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(tempfile.mkdtemp(prefix="sql-manager-registry-", dir=ROOT))
        self.identity = IdentityStub()
        self.authorization = AuthorizationStub()
        self.authorization.allowed = {"sql-manager:view", "sql-manager:admin",
                                      "admin:accounts:view"}
        self.audit = FakeAudit()
        self.provider = AdapterProvider()
        self.server_rows = {
            "account-a": [{"id": "server-a", "account_id": "account-a", "name": "SQL A"}],
            "account-b": [{"id": "server-b", "account_id": "account-b", "name": "SQL B"}],
        }
        self.service_owners = {
            ("account-a", "svc-a"): "sql-manager",
            ("account-b", "svc-b"): "sql-manager",
        }
        self.service_rows = {
            "account-a": ({"id": "svc-a", "name": "SQL", "status": "active",
                           "catalog_status": "active", "service_type": "sql-manager.sql",
                           "plugin_id": "sql-manager", "service_key": "sql-manager.sql"},),
            "account-b": ({"id": "svc-b", "name": "SQL", "status": "active",
                           "catalog_status": "active", "service_type": "sql-manager.sql",
                           "plugin_id": "sql-manager", "service_key": "sql-manager.sql"},),
        }
        self.registry_store = SQLiteResourceRegistry(
            self.temp / "registry.sqlite3",
            service_is_active=self.service_is_active,
            services_for_account=lambda account: self.service_rows.get(account, ()),
            core_servers_for_account=lambda account: self.server_rows.get(account, ()),
        )
        self.registry_store.initialize_schema()
        self.registry_store.synchronize_lifecycle({"core": True, "sql-manager": True})
        raw_manifest = json.loads((ROOT / "flare_sql_manager" / "manifest.json").read_text(encoding="utf-8"))
        self.manifest = manifest_from_mapping(raw_manifest)
        from dataclasses import replace
        self.manifest = replace(self.manifest, services=("sql-manager.sql",))
        self.source = PluginSource(
            self.manifest, create_plugin,
            port_keys=("sql-manager.sql", "core.service_entitlements",
                       "core.customer_storage",
                       "core.account_context", "core.account_directory", "core.resource_authorization",
                       "sql-manager.signon"),
            resource_read_types=("database",),
        )
        self.services = type("Services", (), {})()
        self.services.identity = self.identity
        self.services.authorization = self.authorization
        self.services.audit = self.audit
        self.services.client_context = lambda: ClientContext(self.identity.account, self.identity.account)
        self.services.plugin_ports = {
            "sql-manager.sql": self.provider,
            "sql-manager.signon": self.provider,
            "core.service_entitlements": None,
            "core.account_context": lambda account_id: (
                ClientContext(account_id, account_id, delegated=True)
                if account_id in {"account-a", "account-b"} else None),
            "core.account_directory": FakeAccountDirectory(),
            "core.resource_authorization": FakeResourceAuthorization(),
        }
        self.customer_storage = FakeCustomerStoragePort()
        self.services.plugin_ports["core.customer_storage"] = self.customer_storage
        self.services.hosting_context = None
        self.services.secrets = None
        self.entitlements = FakeEntitlements({
            "databases": {"value": 8, "unit": "count"},
            "sql_users": {"value": 8, "unit": "count"},
            "storage": {"value": 2048, "unit": "bytes"},
        })
        self.account_context_enabled = True
        self.services.plugin_ports["core.service_entitlements"] = self.entitlements
        self.services.plugin_ports["core.account_context"] = lambda account_id: (
            ClientContext(account_id, account_id, delegated=True)
            if self.account_context_enabled and account_id in {"account-a", "account-b"}
            else None)
        self.services.resource_registry = self.registry_store
        self.services.resources = self.registry_store.for_plugin(
            "sql-manager", self.manifest,
            readable_types=("database",), identity=self.identity,
            client_context=self.services.client_context,
            authorization=self.authorization,
            active_plugin=lambda _plugin: True)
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
            template_folder=str(ROOT / "templates"),
        )

    def client_with_csrf(self, app):
        client = app.test_client()
        with client.session_transaction() as session:
            session["_core_csrf_token"] = "synthetic-csrf-token-long-enough-for-test"
        return client, "synthetic-csrf-token-long-enough-for-test"

    def test_sql_pages_inherit_core_dashboard_shell_and_scope_plugin_styles(self):
        app = self.create_app()
        app.context_processor(lambda: {
            "dashboard_shell_tools": [{
                "path": "/sql-manager",
                "name": ("Gestor SQL", "SQL Manager"),
                "description": ("Bases de dados", "Databases"),
                "category": ("Dados", "Data"),
                "state": "operational",
            }],
            "dashboard_logout_enabled": True,
        })
        client, _token = self.client_with_csrf(app)

        pages = [client.get("/sql-manager"), client.get("/sql-manager/admin")]
        self.identity.role = "superadmin"
        pages.append(client.get("/sql-manager"))

        for response in pages:
            self.assertEqual(response.status_code, 200)
            html = response.get_data(as_text=True)
            self.assertEqual(html.count("<html"), 1)
            self.assertEqual(html.count("<body>"), 1)
            self.assertIn("47Flare Mission Control", html)
            self.assertIn('class="command-search"', html)
            self.assertIn('class="dock"', html)
            self.assertIn('href="/sql-manager"', html)
            self.assertIn('class="sql-manager', html)
            self.assertIn('name="csrf" value="synthetic-csrf-token-long-enough-for-test"', html)
            self.assertNotIn('class="wrap"', html)

        css = client.get("/sql-manager/static/sql_manager.css")
        self.assertEqual(css.status_code, 200)
        stylesheet = css.get_data(as_text=True)
        css.close()
        self.assertIn("var(--panel)", stylesheet)
        self.assertIn(".sql-manager .stats", stylesheet)
        self.assertNotIn(":root", stylesheet)
        self.assertNotIn("body{", stylesheet)
        self.assertNotIn(".dock", stylesheet)

    def test_core_enforces_authz_csrf_and_allowed_operations(self):
        app = self.create_app()
        manager = app.extensions["47flare.plugin_manager"]
        self.assertIn("sql-manager:sql-write", manager.permissions)
        self.assertEqual(manager.permission_owners["sql-manager:sql-write"], {"sql-manager"})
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
        listing_response = client.get("/sql-manager/api/databases")
        listed = listing_response.json["databases"]
        self.assertEqual({item["name"] for item in listed}, {"acctadb_demo", "acctadb_new"},
                         listing_response.get_data(as_text=True))
        audit_text = repr(self.audit.events).lower()
        self.assertNotIn("password", audit_text)
        self.assertNotIn("synthetic-only", audit_text)

    def test_registry_only_inventory_is_account_and_service_scoped_without_sql_calls(self):
        app = self.create_app()
        self.identity.account = "account-a"
        self.authorization.allowed = {"sql-manager:view"}
        self.services.resources.register(
            "account-a", "svc-a", "database", "server-a:registry-only-a",
            {"database_name": "acctadb_registry_only_a", "server_id": "server-a",
             "usage_measurable": False})
        self.services.resources.register(
            "account-b", "svc-b", "database", "server-b:registry-only-b",
            {"database_name": "acctbdb_registry_only_b", "server_id": "server-b",
             "usage_measurable": False})
        before_a = self.provider.adapters["account-a"].list_database_calls
        before_b = self.provider.adapters["account-b"].list_database_calls

        client = app.test_client()
        account_a = client.get("/sql-manager/api/registry/databases")
        self.assertEqual(account_a.status_code, 200, account_a.get_json())
        self.assertEqual(account_a.json["account_id"], "account-a")
        self.assertEqual(account_a.json["service_id"], "svc-a")
        self.assertEqual([row["name"] for row in account_a.json["databases"]],
                         ["acctadb_registry_only_a"])

        self.identity.account = "account-b"
        account_b = client.get("/sql-manager/api/registry/databases")
        self.assertEqual(account_b.status_code, 200, account_b.get_json())
        self.assertEqual(account_b.json["account_id"], "account-b")
        self.assertEqual(account_b.json["service_id"], "svc-b")
        self.assertEqual([row["name"] for row in account_b.json["databases"]],
                         ["acctbdb_registry_only_b"])
        self.assertEqual(self.provider.adapters["account-a"].list_database_calls, before_a)
        self.assertEqual(self.provider.adapters["account-b"].list_database_calls, before_b)

        self.authorization.allowed.clear()
        denied = client.get("/sql-manager/api/registry/databases")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.provider.adapters["account-a"].list_database_calls, before_a)
        self.assertEqual(self.provider.adapters["account-b"].list_database_calls, before_b)

    def test_dashboard_user_management_privileges_and_admin_authorization(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        dashboard = client.get("/sql-manager")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Bases de dados", dashboard.data)
        self.assertIn(b"Utilizadores SQL", dashboard.data)
        self.assertEqual(client.get("/sql-manager/admin").status_code, 200)
        denied = client.post("/sql-manager/users", json={"username": "acctausr_web"},
                             headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 403)
        self.authorization.allowed.add("sql-manager:manage")
        created = client.post("/sql-manager/users", json={"username": "acctausr_web"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201, created.get_json())
        self.assertTrue(created.json["show_once"])
        password = created.json["generated_password"]
        self.assertNotIn(password, repr(self.audit.events))
        grants = client.post("/sql-manager/privileges", json={
            "username": "acctausr_web", "database": "acctadb_demo",
            "privileges": ["SELECT"], "replace": True,
        }, headers={"X-CSRF-Token": token})
        self.assertEqual(grants.status_code, 200, grants.get_json())
        self.assertEqual(grants.json["privileges"], ["SELECT"])
        rotated = client.post("/sql-manager/users/password",
                              json={"username": "acctausr_web"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(rotated.status_code, 200)
        self.assertNotEqual(rotated.json["generated_password"], password)
        self.authorization.allowed.add("sql-manager:delete")
        missing_confirmation = client.post(
            "/sql-manager/users/delete", json={"username": "acctausr_web"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(missing_confirmation.status_code, 400)
        self.assertIn("acctausr_web", self.provider.adapters["account-a"].users)
        wrong_confirmation = client.post(
            "/sql-manager/users/delete",
            json={"username": "acctausr_web", "confirm_username": "other_user"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(wrong_confirmation.status_code, 400)
        self.assertIn("acctausr_web", self.provider.adapters["account-a"].users)
        deleted = client.post(
            "/sql-manager/users/delete",
            json={"username": "acctausr_web", "confirm_username": "acctausr_web"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(deleted.status_code, 200, deleted.get_json())
        self.assertNotIn("acctausr_web", self.provider.adapters["account-a"].users)
        self.authorization.allowed.remove("sql-manager:admin")
        self.assertEqual(client.get("/sql-manager/admin").status_code, 403)

    def test_phpmyadmin_action_requires_ready_gateway_and_active_owned_database(self):
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        hidden = client.get("/sql-manager")
        self.assertEqual(hidden.status_code, 200)
        self.assertNotIn(b"Abrir phpMyAdmin", hidden.data)
        self.provider.gateway_ready = True
        visible = client.get("/sql-manager")
        self.assertEqual(visible.status_code, 200)
        self.assertIn(b"phpMyAdmin \xc2\xb7 Leitura", visible.data)
        self.assertIn(b"/dashboard/application-gateway/launch/sql-manager.database", visible.data)
        self.assertIn(b'name="csrf_token"', visible.data)
        self.assertIn(b"name=\"resource_id\" value=\"res_", visible.data)
        self.assertTrue(all(item[0] == "sql-manager.database"
                            for item in self.provider.gateway_checks))

    def test_write_phpmyadmin_action_requires_explicit_capability(self):
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        self.provider.gateway_ready = True
        without_grant = client.get("/sql-manager")
        self.assertNotIn(b"Escrita autorizada", without_grant.data)
        self.authorization.allowed.add("sql-manager:sql-write")
        self.provider.adapters["account-a"].db_privileges["acctausr_reader"] = [
            "SELECT", "INSERT", "CREATE"]
        with_grant = client.get("/sql-manager")
        self.assertIn(b"Escrita autorizada", with_grant.data)
        self.assertIn(b"/dashboard/application-gateway/launch/sql-manager.database.write",
                      with_grant.data)
        self.assertTrue(any(item[0] == "sql-manager.database.write"
                            and item[4] == "sql-manager:sql-write"
                            for item in self.provider.gateway_checks))

    def test_audit_unavailable_blocks_mutation(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        self.audit.fail = True
        response = client.post("/sql-manager/databases", json={"name": "acctadb_noaudit"},
                               headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("acctadb_noaudit", self.provider.adapters["account-a"].databases)

    def test_service_entitlement_is_required_and_provider_cap_can_only_narrow(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        self.entitlements.limits = {}
        denied = client.post("/sql-manager/databases", json={"name": "acctadb_quota"},
                             headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 503)
        self.assertEqual(denied.json["error"], "database_quota_unavailable")
        self.assertNotIn("acctadb_quota", self.provider.adapters["account-a"].databases)
        self.entitlements.limits = {
            "databases": {"value": 10, "unit": "count"},
            "sql_users": {"value": 7, "unit": "count"},
        }
        self.provider.adapters["account-a"].config = __import__("dataclasses").replace(
            self.provider.adapters["account-a"].config, max_databases=2, max_sql_users=4)
        created = client.post("/sql-manager/databases", json={"name": "acctadb_quota"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201, created.get_json())
        self.assertEqual(self.provider.adapters["account-a"].config.max_databases, 2)
        self.assertEqual(self.entitlements.calls[-1],
                         ("sql-manager.sql", "sql-manager:manage", None))

    def test_bad_entitlement_unit_or_type_fails_closed(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        for limits in (
                {"databases": {"value": 2, "unit": "bytes"}},
                {"databases": {"value": True, "unit": "count"}},
                {"databases": {"value": -1, "unit": "count"}}):
            self.entitlements.limits = limits
            response = client.post("/sql-manager/databases", json={"name": "acctadb_badquota"},
                                   headers={"X-CSRF-Token": token})
            self.assertEqual(response.status_code, 503)
            self.assertNotIn("acctadb_badquota", self.provider.adapters["account-a"].databases)

    def test_registry_isolates_accounts_and_resource_ids(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        created = client.post("/sql-manager/databases", json={"name": "acctadb_private"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201)
        foreign_id = created.json["id"]
        self.identity.account = "account-b"
        listing_response = client.get("/sql-manager/api/databases")
        visible_b = listing_response.json["databases"]
        self.assertEqual({item["name"] for item in visible_b}, {"acctbdb_demo"}, listing_response.get_data(as_text=True))
        denied = client.post("/sql-manager/databases/delete",
                             json={"resource_id": foreign_id, "confirm_name": "acctadb_private"},
                             headers={"X-CSRF-Token": token})
        self.assertIn(denied.status_code, {403, 404}, denied.get_json())
        self.assertIn("acctadb_private", self.provider.adapters["account-a"].databases)

    def test_delete_unknown_or_foreign_registry_id_permission_denial_is_not_found(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:delete")

        class HiddenResourceRegistry:
            def get(self, _resource_id, *, permission):
                self_permission = permission
                if self_permission != "sql-manager:delete":
                    raise AssertionError("unexpected_resource_permission")
                raise PermissionError("database_resource_not_authorized")

        with patch("flare_sql_manager.DatabaseRegistry.from_context",
                   return_value=HiddenResourceRegistry()):
            denied = client.post(
                "/sql-manager/databases/delete",
                json={"resource_id": "foreign-resource-id",
                      "confirm_name": "acctadb_demo", "server_id": "server-a"},
                headers={"X-CSRF-Token": token})

        self.assertEqual(denied.status_code, 404, denied.get_json())
        self.assertEqual(denied.get_json(), {"error": "database_resource_not_authorized"})
        self.assertIn("acctadb_demo", self.provider.adapters["account-a"].databases)

    def test_registry_marks_out_of_band_database_removal_stale(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        created = client.post("/sql-manager/databases", json={"name": "acctadb_gone"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201)
        self.provider.adapters["account-a"].databases.remove("acctadb_gone")
        listed = client.get("/sql-manager/api/databases").json["databases"]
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

    def test_database_delete_preserves_sanitized_mariadb_error_code(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.update({"sql-manager:manage", "sql-manager:delete"})
        created = client.post("/sql-manager/databases", json={"name": "acctadb_delete_error"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201, created.get_json())

        def denied_drop(_name, *, confirm_name):
            raise MariaDBError("sql_permission_denied")

        self.provider.adapters["account-a"].delete_database = denied_drop
        response = client.post(
            "/sql-manager/databases/delete",
            json={"resource_id": created.json["id"], "confirm_name": "acctadb_delete_error"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"error": "sql_permission_denied"})
        self.assertIn("acctadb_delete_error", self.provider.adapters["account-a"].databases)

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
        self.services.plugin_ports = {"core.service_entitlements": self.entitlements}
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.assertEqual(client.get("/sql-manager").status_code, 503)
        self.services.plugin_ports = {
            "sql-manager.sql": self.provider,
            "core.service_entitlements": self.entitlements,
            "core.account_context": lambda account_id: ClientContext(account_id, account_id),
            "core.account_directory": FakeAccountDirectory(),
        }
        app_disabled = self.create_app(enabled=False)
        self.assertEqual(app_disabled.test_client().get("/sql-manager").status_code, 404)

    def test_registry_scope_must_be_host_approved(self):
        source_without_scope = PluginSource(
            self.manifest, create_plugin, port_keys=("sql-manager.sql", "core.service_entitlements"))
        app = create_core_app(
            secret_key="sql-manager-synthetic-test-session-key-only",
            services=self.services, sources=(source_without_scope,),
            trusted_plugins={"sql-manager"}, enabled_plugins={"sql-manager"},
            csrf_protector=self.csrf,
            template_folder=str(ROOT / "templates"),
        )
        response = app.test_client().get("/sql-manager")
        self.assertEqual(response.status_code, 503)

    def test_superadmin_gets_explicit_account_picker_and_no_database_bypass(self):
        app = self.create_app()
        self.identity.role = "superadmin"
        client, _token = self.client_with_csrf(app)

        landing = client.get("/sql-manager")
        self.assertEqual(landing.status_code, 200)
        self.assertIn(b"Navega\xc3\xa7\xc3\xa3o do Mission Control", landing.data)
        self.assertIn(b"Selecionar cliente", landing.data)
        self.assertIn(b"Synthetic A", landing.data)
        self.assertIn(b"Synthetic B", landing.data)

        selected = client.get("/sql-manager?account_id=account-a")
        self.assertEqual(selected.status_code, 200)
        self.assertIn(b"Cliente selecionado", selected.data)
        self.assertIn(b"Bases associadas", selected.data)
        self.assertIn(b"A gest\xc3\xa3o de uma base requer autoriza\xc3\xa7\xc3\xa3o expl\xc3\xadcita do Core", selected.data)
        self.assertEqual(client.get("/sql-manager?account_id=account-customer").status_code, 404)

        before_a = set(self.provider.adapters["account-a"].databases)
        before_b = set(self.provider.adapters["account-b"].databases)
        denied = client.get("/sql-manager/api/databases?account_id=account-a")
        self.assertEqual(denied.status_code, 200)
        self.assertEqual(denied.json["databases"], [])
        self.assertEqual(self.provider.adapters["account-a"].list_database_calls, 0)
        self.assertEqual(self.provider.adapters["account-b"].list_database_calls, 0)
        self.assertEqual(set(self.provider.adapters["account-a"].databases), before_a)
        self.assertEqual(set(self.provider.adapters["account-b"].databases), before_b)

    def test_superadmin_resource_authorization_is_scoped_to_synthetic_accounts_a_and_b(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        created = {}
        for account, name in (("account-a", "acctadb_admin_a"),
                              ("account-b", "acctbdb_admin_b")):
            self.identity.account = account
            response = client.post("/sql-manager/databases", json={"name": name},
                                   headers={"X-CSRF-Token": token})
            self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
            created[account] = response.json["id"]

        facade = self.services.plugin_ports["core.resource_authorization"]
        facade.owners.update({created["account-a"]: "account-a",
                              created["account-b"]: "account-b"})
        self.identity.account = "superadmin"
        self.identity.role = "superadmin"

        saved_authorize = facade.authorize
        facade.authorize = None
        no_admin_facade = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"], "operation": "view"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(no_admin_facade.status_code, 503)
        self.assertEqual(self.provider.adapters["account-a"].list_user_calls, 0)
        facade.authorize = saved_authorize

        no_csrf = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"], "operation": "view"})
        self.assertNotEqual(no_csrf.status_code, 200)
        self.assertEqual(facade.calls, [])

        a_view = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"], "operation": "view"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(a_view.status_code, 200, a_view.get_data(as_text=True))
        self.assertIn(b"acctadb_admin_a", a_view.data)
        self.assertNotIn(b"acctbdb_admin_b", a_view.data)
        self.assertEqual(facade.revoked, ["R" * 48])

        facade.fail_revalidation_at = facade.revalidation_count + 2
        calls_before_revoke = self.provider.adapters["account-a"].list_user_calls
        revoked_before_effect = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"], "operation": "view"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(revoked_before_effect.status_code, 403)
        self.assertEqual(revoked_before_effect.json["diagnostic"], {
            "stage": "revalidate", "code": "authorization_revalidation_denied"})
        self.assertEqual(self.provider.adapters["account-a"].list_user_calls, calls_before_revoke)
        facade.fail_revalidation_at = None

        crossed = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-b"], "operation": "view"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(crossed.status_code, 404)
        calls_before_cross = len(facade.calls)
        self.assertEqual(calls_before_cross, 4)
        self.assertEqual(len(facade.calls), calls_before_cross)  # Registry rejects before grant.

        denied_manage = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"],
            "operation": "manage", "action": "grant", "username": "acctausr_reader",
            "privileges": ["SELECT"]}, headers={"X-CSRF-Token": token})
        self.assertEqual(denied_manage.status_code, 403)
        self.assertEqual(denied_manage.json["diagnostic"], {
            "stage": "authorize", "code": "admin_authorization_denied"})
        facade.allowed.add("manage")
        managed = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"],
            "operation": "manage", "action": "grant", "username": "acctausr_reader",
            "privileges": ["SELECT"]}, headers={"X-CSRF-Token": token})
        self.assertEqual(managed.status_code, 303, managed.get_data(as_text=True))
        self.assertIn("admin_privileges_updated", managed.headers["Location"])
        self.assertEqual(facade.revoked[-1], "R" * 48)
        self.assertIn(("account-a", created["account-a"], "manage"), facade.calls)

        facade.allowed.add("delete")
        deleted = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"],
            "operation": "delete", "confirm_name": "acctadb_admin_a"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(deleted.status_code, 303, deleted.get_data(as_text=True))
        self.assertIn("admin_database_deleted", deleted.headers["Location"])
        self.assertNotIn("acctadb_admin_a", self.provider.adapters["account-a"].databases)
        self.assertIn("acctbdb_admin_b", self.provider.adapters["account-b"].databases)
        self.assertIn(("account-a", created["account-a"], "delete"), facade.calls)

    def test_admin_authorization_diagnostic_redacts_unknown_provider_errors(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        self.identity.account = "account-a"
        created = client.post("/sql-manager/databases", json={"name": "acctadb_diag"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201)
        resource_id = created.json["id"]
        facade = self.services.plugin_ports["core.resource_authorization"]
        facade.owners[resource_id] = "account-a"
        self.identity.account = "superadmin"
        self.identity.role = "superadmin"

        secretish = "authorization backend failed with private detail"
        facade.authorize = lambda **_kwargs: (_ for _ in ()).throw(RuntimeError(secretish))
        denied = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": resource_id, "operation": "view"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 503)
        self.assertEqual(denied.json["error"], "admin_operation_unavailable")
        self.assertEqual(denied.json["diagnostic"], {
            "stage": "authorize", "code": "authorization_unavailable"})
        self.assertNotIn(secretish, denied.get_data(as_text=True))
        self.assertNotIn(secretish, repr(self.audit.events))
        event = next(fields for name, fields, _context in reversed(self.audit.events)
                     if name.endswith(".sql_manager.admin_resource_operation"))
        self.assertEqual(event["reason_code"], "authorization_unavailable")
        self.assertEqual(event["metadata"]["state"], "authorize")
        self.assertEqual(event["metadata"]["resource_type"], "database")
        self.assertNotIn(resource_id, repr(event))

    def test_superadmin_registry_reads_are_account_scoped_and_revalidated(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        created_a = client.post("/sql-manager/databases", json={"name": "acctadb_admin_a"},
                                headers={"X-CSRF-Token": token})
        self.assertEqual(created_a.status_code, 201, created_a.get_json())
        self.identity.account = "account-b"
        created_b = client.post("/sql-manager/databases", json={"name": "acctbdb_admin_b"},
                                headers={"X-CSRF-Token": token})
        self.assertEqual(created_b.status_code, 201, created_b.get_json())

        self.identity.role = "superadmin"
        self.identity.account = "superadmin"
        self.entitlements.calls.clear()
        a = client.get("/sql-manager/api/admin/databases?account_id=account-a")
        self.assertEqual(a.status_code, 200, a.get_data(as_text=True))
        self.assertEqual(a.json["account_id"], "account-a")
        self.assertIn("acctadb_admin_a", {row["name"] for row in a.json["databases"]})
        self.assertNotIn("acctbdb_admin_b", {row["name"] for row in a.json["databases"]})

        b = client.get("/sql-manager/api/admin/databases?account_id=account-b")
        self.assertEqual(b.status_code, 200, b.get_data(as_text=True))
        self.assertEqual(b.json["account_id"], "account-b")
        self.assertIn("acctbdb_admin_b", {row["name"] for row in b.json["databases"]})
        self.assertNotIn("acctadb_admin_a", {row["name"] for row in b.json["databases"]})

        admin_dashboard = client.get("/sql-manager?account_id=account-b")
        self.assertEqual(admin_dashboard.status_code, 200, admin_dashboard.get_data(as_text=True))
        self.assertIn(b"acctbdb_admin_b", admin_dashboard.data)
        self.assertNotIn(b"acctadb_admin_a", admin_dashboard.data)
        admin_ui = client.get("/sql-manager/ui?account_id=account-b")
        self.assertEqual(admin_ui.status_code, 200, admin_ui.get_data(as_text=True))
        self.assertIn(b"acctbdb_admin_b", admin_ui.data)
        self.assertNotIn(b"acctadb_admin_a", admin_ui.data)
        self.assertEqual(self.provider.adapters["account-a"].list_database_calls, 0)
        self.assertEqual(self.provider.adapters["account-b"].list_database_calls, 0)
        before_a = set(self.provider.adapters["account-a"].databases)
        before_b = set(self.provider.adapters["account-b"].databases)
        refused = client.post("/sql-manager/databases", json={
            "name": "acctbdb_admin_extra", "account_id": "account-b"},
            headers={"X-CSRF-Token": "synthetic-csrf-token-long-enough-for-test"})
        self.assertEqual(refused.status_code, 403)
        self.assertEqual(client.get("/sql-manager/users?account_id=account-b").status_code, 403)
        self.assertEqual(client.get(
            "/sql-manager/privileges?account_id=account-b&database=acctbdb_admin_b"
        ).status_code, 403)
        self.assertEqual(set(self.provider.adapters["account-a"].databases), before_a)
        self.assertEqual(set(self.provider.adapters["account-b"].databases), before_b)

        self.account_context_enabled = False
        revoked = client.get("/sql-manager/api/admin/databases?account_id=account-b")
        self.assertEqual(revoked.status_code, 403)

    def test_customer_storage_reporting_uses_only_authorized_registry_resources_a_b(self):
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.authorization.allowed.add("sql-manager:manage")
        created = {}
        for account, database in (("account-a", "acctadb_storage"),
                                  ("account-b", "acctbdb_storage")):
            self.identity.account = account
            response = client.post("/sql-manager/databases", json={"name": database},
                                   headers={"X-CSRF-Token": token})
            self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
            created[account] = response.json["id"]

        registry_auth = self.services.plugin_ports["core.resource_authorization"]
        registry_auth.owners.update({resource_id: account
                                     for account, resource_id in created.items()})
        self.identity.account = "superadmin"
        self.identity.role = "superadmin"
        self.customer_storage.calls.clear()

        for account, expected_db in (("account-a", "acctadb_storage"),
                                     ("account-b", "acctbdb_storage")):
            response = client.post("/sql-manager/admin/database", json={
                "account_id": account, "resource_id": created[account],
                "operation": "view",
            }, headers={"X-CSRF-Token": token})
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
            self.assertIn(expected_db.encode(), response.data)

        self.assertEqual([item["resource_id"] for item in self.customer_storage.calls],
                         [created["account-a"], created["account-b"]])
        for item in self.customer_storage.calls:
            self.assertEqual(item["usage_bytes"], 1536)
            self.assertEqual(item["assigned_bytes"], 2048)
            self.assertEqual(item["state"], "estimated")
            self.assertTrue(item["measured_at"].endswith("+00:00"))

        # A denied or revoked admin request must never write another reading.
        registry_auth.allowed.clear()
        denied = client.post("/sql-manager/admin/database", json={
            "account_id": "account-a", "resource_id": created["account-a"],
            "operation": "view",
        }, headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(len(self.customer_storage.calls), 2)

    def test_client_storage_reporting_uses_registry_ids_and_isolates_accounts(self):
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        for account in ("account-a", "account-b"):
            self.identity.role = "client"
            self.identity.account = account
            response = client.get("/sql-manager/ui")
            self.assertEqual(response.status_code, 200)
            discovered = self.services.resources.discover(
                "database", permission="sql-manager:view")
            owned_ids = {resource.id for resource in discovered
                         if resource.account_id == account}
            other_ids = {resource.id for resource in discovered
                         if resource.account_id != account}
            reported_ids = {item["resource_id"] for item in self.customer_storage.calls}
            self.assertTrue(owned_ids)
            self.assertTrue(owned_ids.issubset(reported_ids))
            self.assertTrue(other_ids.isdisjoint(reported_ids))
            self.assertTrue(all(item["state"] == "estimated"
                                and item["assigned_bytes"] == 2048
                                for item in self.customer_storage.calls))
            self.customer_storage.calls.clear()

    def test_storage_provider_port_absence_keeps_sql_ui_available_and_unmeasured(self):
        self.services.plugin_ports.pop("core.customer_storage")
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        response = client.get("/sql-manager/ui")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.customer_storage.calls, [])

    def test_storage_reporting_failure_emits_sanitized_core_audit_event(self):
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        self.customer_storage.fail = True

        response = client.get("/sql-manager/ui")

        self.assertEqual(response.status_code, 200)
        matches = [item for item in self.audit.events
                   if item[0].endswith("sql_manager.storage_measurement")]
        self.assertTrue(matches)
        _event, fields, _context = matches[-1]
        self.assertEqual(fields["result"], "unavailable")
        self.assertEqual(fields["reason_code"], "provider_unavailable")
        self.assertEqual(fields["metadata"]["resource_type"], "database")
        self.assertEqual(fields["metadata"]["state"], "unavailable")
        self.assertNotIn("resource_id", fields)
        self.assertNotIn("usage_bytes", fields)
        self.assertNotIn("assigned_bytes", fields)

    def test_superadmin_registry_discovery_filters_foreign_account_records(self):
        from types import SimpleNamespace

        rows = [
            SimpleNamespace(id="resource-a", type="database", account_id="account-a",
                            service_id="svc-a", metadata={
                                "database_name": "acctadb_owned", "server_id": "server-a"},
                            status="active", revision=1),
            SimpleNamespace(id="resource-b", type="database", account_id="account-b",
                            service_id="svc-a", metadata={
                                "database_name": "acctbdb_foreign", "server_id": "server-a"},
                            status="active", revision=1),
        ]

        class View:
            def resolve_service_id(self, _service_key, *, permission, context=None):
                return "svc-a"

            def discover(self, _resource_type, *, permission, context=None,
                         service_id=None, limit=100):
                return rows

        services = type("Services", (), {})()
        services.resources = View()
        services.client_context = lambda: None
        context = type("Context", (), {"services": services})()
        registry = DatabaseRegistry.from_context(
            context, permission="sql-manager:view",
            admin_context=ClientContext("account-a", "account-a", delegated=True))
        self.assertIsNotNone(registry)
        self.assertEqual([row["name"] for row in registry.discover(
            permission="sql-manager:view")], ["acctadb_owned"])


    def test_client_view_does_not_show_ungranted_management_controls(self):
        self.authorization.allowed = {"sql-manager:view"}
        app = self.create_app()
        response = app.test_client().get("/sql-manager/ui")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'id="database-create"', response.data)
        self.assertNotIn(b'id="user-create"', response.data)
        self.assertNotIn(b"data-delete-db", response.data)
        self.assertNotIn(b"data-rotate-user", response.data)
        self.assertNotIn(b"data-delete-user", response.data)

    def test_superadmin_context_capabilities_fail_closed_when_missing(self):
        self.identity.role = "superadmin"
        self.services.plugin_ports.pop("core.account_context")
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        response = client.get("/sql-manager")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"A sele\xc3\xa7\xc3\xa3o administrativa n\xc3\xa3o est\xc3\xa1 dispon\xc3\xadvel", response.data)

    def test_superadmin_context_revocation_is_rechecked(self):
        class DirectoryWithRevokedAccount:
            def for_plugin(self, _plugin_id, _permissions=()):
                return self

            def list_active(self):
                return ({"id": "account-revoked", "name": "Recently active"},)

        self.identity.role = "superadmin"
        self.services.plugin_ports["core.account_directory"] = DirectoryWithRevokedAccount()
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        response = client.get("/sql-manager?account_id=account-revoked")
        self.assertEqual(response.status_code, 404)

    def test_client_cannot_select_another_account_through_picker_parameter(self):
        app = self.create_app()
        client, _token = self.client_with_csrf(app)
        response = client.get("/sql-manager?account_id=account-b")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"acctadb_demo", response.data)
        self.assertNotIn(b"acctbdb_demo", response.data)

    def test_multi_server_selection_is_account_scoped_and_resource_bound(self):
        class MultiProvider:
            def __init__(self):
                second = FakeAdapter("server-a2", {"acctadb_second"})
                self.adapters = {
                    ("account-a", "server-a"): FakeAdapter("server-a", {"acctadb_demo"}),
                    ("account-a", "server-a2"): second,
                    ("account-b", "server-b"): FakeAdapter("server-b", {"acctbdb_demo"}),
                }

            def server_ids_for_account(self, account_id):
                return tuple(server for owner, server in self.adapters if owner == account_id)

            def for_server(self, account_id, server_id):
                if (account_id, server_id) not in self.adapters:
                    raise PermissionError("sql_server_not_authorized")
                return self.adapters[(account_id, server_id)]

            def for_account(self, account_id):
                ids = self.server_ids_for_account(account_id)
                if len(ids) != 1:
                    raise RuntimeError("server_selection_required")
                return self.for_server(account_id, ids[0])

        self.services.plugin_ports["sql-manager.sql"] = MultiProvider()
        self.authorization.allowed.update({"sql-manager:manage", "sql-manager:delete"})
        app = self.create_app()
        client, token = self.client_with_csrf(app)
        self.assertEqual(client.get("/sql-manager/ui").status_code, 503)
        second_page = client.get("/sql-manager/ui?server_id=server-a2")
        self.assertEqual(second_page.status_code, 200)
        self.assertIn(b"acctadb_second", second_page.data)
        created = client.post("/sql-manager/databases",
                              json={"name": "acctadb_new2", "server_id": "server-a2"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(created.status_code, 201)
        second = self.services.plugin_ports["sql-manager.sql"].adapters[("account-a", "server-a2")]
        self.assertIn("acctadb_new2", second.databases)
        denied_privilege = client.get(
            "/sql-manager/privileges?server_id=server-a2&username=acctadb_user"
            "&database=acctadb_demo")
        self.assertEqual(denied_privilege.status_code, 404)
        denied = client.post("/sql-manager/databases",
                             json={"name": "acctadb_forged", "server_id": "server-b"},
                             headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 503)
        self.assertNotIn("acctadb_forged", second.databases)

        foreign_server_resource = client.get(
            "/sql-manager/api/databases?server_id=server-a", headers={"X-CSRF-Token": token})
        self.assertEqual(foreign_server_resource.status_code, 200)
        resource_id = next(item["id"] for item in foreign_server_resource.json["databases"]
                           if item["name"] == "acctadb_demo")
        swapped = client.post("/sql-manager/databases/delete",
                              json={"server_id": "server-a2", "resource_id": resource_id,
                                    "confirm_name": "acctadb_demo"},
                              headers={"X-CSRF-Token": token})
        self.assertEqual(swapped.status_code, 404)
        self.assertIn("acctadb_demo",
                      self.services.plugin_ports["sql-manager.sql"]
                      .adapters[("account-a", "server-a")].databases)
        second_listing = client.get("/sql-manager/api/databases?server_id=server-a2")
        self.assertEqual(second_listing.status_code, 200)
        self.assertEqual({item["name"] for item in second_listing.json["databases"]},
                         {"acctadb_new2", "acctadb_second"})

        self.identity.account = "account-b"
        foreign_account = client.get("/sql-manager/ui?server_id=server-a2")
        self.assertEqual(foreign_account.status_code, 503)


class CustomerStorageAccountingTests(unittest.TestCase):
    def test_service_limit_requires_bytes_unit_and_integer(self):
        self.assertEqual(assigned_storage_bytes({
            "storage": {"value": 4096, "unit": "bytes"}}), 4096)
        self.assertIsNone(assigned_storage_bytes({
            "storage": {"value": 4, "unit": "GB"}}))
        self.assertIsNone(assigned_storage_bytes({
            "storage": {"value": "4096", "unit": "bytes"}}))

    def test_unavailable_measurement_is_null_not_zero(self):
        port = FakeCustomerStoragePort()
        self.assertTrue(record_unavailable(
            port, resource_id="res_synthetic", assigned_bytes=None,
            measured_at="2026-11-28T00:00:00+00:00"))
        self.assertEqual(port.calls, [{
            "resource_id": "res_synthetic", "usage_bytes": None,
            "assigned_bytes": None, "state": "unavailable",
            "measured_at": "2026-11-28T00:00:00+00:00",
        }])

    def test_invalid_usage_is_never_written_as_a_measurement(self):
        port = FakeCustomerStoragePort()
        self.assertFalse(record_database_measurement(
            port, resource_id="res_synthetic", usage_bytes=-1))
        self.assertFalse(record_database_measurement(
            port, resource_id="res_synthetic", usage_bytes=2**63))
        self.assertFalse(record_database_measurement(
            port, resource_id="res_synthetic", usage_bytes=0,
            assigned_bytes=-1))
        self.assertEqual(port.calls, [])


if __name__ == "__main__":
    unittest.main()
