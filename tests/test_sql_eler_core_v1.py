from dataclasses import dataclass
import importlib.util
import importlib
import importlib.resources
from pathlib import Path
import sys
import types
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

from flask import Flask

from plugins.sql_eler import create_plugin, load_manifest
from plugins.sql_eler.authorization import AuthorizationRequired
from plugins.sql_eler.database_read_service import ReadProviderFailed
from plugins.sql_eler.core_adapter import CoreSecretFileCredentialsProvider
from plugins.sql_eler.providers.errors import ProviderConfigurationError
from plugins.sql_eler.sql_read_adapter import FakeReadOnlySqlAdapter


DB_ID = "a" * 32


@dataclass(frozen=True)
class Identity:
    subject_id: str = "user-test"
    account_id: str | None = "acct-owner"
    role: str = "client"
    authenticated: bool = True


@dataclass(frozen=True)
class ClientContext:
    owner_account_id: str = "acct-owner"
    access_account_id: str = "acct-owner"
    delegated: bool = False


@dataclass(frozen=True)
class HostingContext:
    hosting_id: str = "hosting-1"
    owner_account_id: str = "acct-owner"


@dataclass(frozen=True)
class AuthorizationRequest:
    identity: object
    permission: str
    client: object
    hosting: object
    resource_id: str


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""
    delegation_id: str | None = None


class IdentityService:
    def __init__(self):
        self.identity = Identity()

    def current_identity(self):
        return self.identity


class AuthorizationService:
    def __init__(self):
        self.allowed = True
        self.calls = []

    def authorize(self, request):
        self.calls.append(request)
        return Decision(self.allowed, delegation_id="delegation-1" if request.client and request.client.delegated else None)


class DelegationService:
    def __init__(self):
        self.active = True

    def revalidate(self, _delegation_id):
        return self.active


class AuditSink:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class Services:
    def __init__(self):
        self.identity = IdentityService()
        self.authorization = AuthorizationService()
        self.audit = AuditSink()
        self.delegation = DelegationService()
        self.secrets = None
        self.client = ClientContext()

    def client_context(self):
        return self.client

    def hosting_context(self, hosting_id):
        return HostingContext(hosting_id)


class Context:
    name = "sql-eler"

    def __init__(self, services, config):
        self.services = services
        self.config = config
        self.blueprints = []
        self.menus = []
        self.permissions = []

    def add_blueprint(self, blueprint, **options):
        self.blueprints.append((blueprint, options))
        self.add_permission(options["permission"])

    def add_menu_item(self, item):
        self.menus.append(item)

    def add_permission(self, permission):
        self.permissions.append(permission)


def _resolve_catalog_record(database_id, _identity, _client):
    if database_id != DB_ID:
        return None
    return {
        "database_id": DB_ID, "owner_account_id": "acct-owner",
        "hosting_id": "hosting-1", "server_id": "server-lab",
        "schema_name": "synthetic_schema",
    }


class CatalogResolver:
    def __call__(self, database_id, identity, client):
        return _resolve_catalog_record(database_id, identity, client)

    def list_authorized(self, identity, client):
        return [DB_ID] if identity.authenticated and client else []


catalog_resolver = CatalogResolver()


def adapter_factory(_authorized_context):
    return FakeReadOnlySqlAdapter({"synthetic_rows": {
        "columns": [{"name": "id", "type": "INTEGER", "primary_key": True}],
        "rows": [{"id": 1}],
    }})


def request_factory(**kwargs):
    return AuthorizationRequest(**kwargs)


class CoreV1PluginTests(unittest.TestCase):
    def test_manifest_uses_core_v1_lifecycle_contract(self):
        manifest = load_manifest()
        self.assertEqual({k: manifest[k] for k in ("name", "version", "api_min", "api_max", "dependencies")}, {
            "name": "sql-eler", "version": "1.0.0", "api_min": "1.1.0",
            "api_max": "1.1.0", "dependencies": [],
        })
        self.assertEqual(manifest["entrypoint"], "plugins.sql_eler:create_plugin")
        self.assertEqual(manifest["api_min"], "1.1.0")
        self.assertEqual(manifest["lifecycle"], ["register", "initialize", "shutdown"])

    def test_common_source_adapter_builds_manifest_and_defers_plugin_factory(self):
        import plugins.sql_eler as package
        from plugins.sql_eler import core_adapter

        class CoreManifest:
            def __init__(self, **kwargs):
                self.fields = kwargs

        class CoreSource:
            def __init__(self, manifest, loader):
                self.manifest = manifest
                self.loader = loader

        core_module = types.ModuleType("core")
        contracts_module = types.ModuleType("core.contracts")
        contracts_module.PluginManifest = CoreManifest
        plugins_module = types.ModuleType("core.plugins")
        plugins_module.PluginSource = CoreSource
        with patch.dict(sys.modules, {
            "core": core_module, "core.contracts": contracts_module,
            "core.plugins": plugins_module,
        }):
            factory = Mock(return_value=object())
            with patch.object(package, "create_plugin", factory):
                source = core_adapter.create_core_source(module_name="plugins.sql_eler")
                self.assertEqual(source.manifest.fields["name"], "sql-eler")
                self.assertEqual(source.manifest.fields["entrypoint"], "plugins.sql_eler:create_plugin")
                self.assertEqual(source.manifest.fields["api_min"], "1.1.0")
                self.assertEqual(source.manifest.fields["dependencies"], ())
                factory.assert_not_called()
                source.loader()
                factory.assert_called_once()

    def test_distribution_metadata_and_installed_import_name_are_self_contained(self):
        package_dir = Path(__file__).parents[1] / "plugins" / "sql_eler"
        with (package_dir / "pyproject.toml").open("rb") as pyproject_file:
            parsed = tomllib.load(pyproject_file)
        project = parsed["project"]
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["requires-python"], ">=3.11")
        setuptools = parsed["tool"]["setuptools"]
        self.assertEqual(set(setuptools["packages"]), {"sql_eler", "sql_eler.providers"})
        self.assertIn("manifest.json", setuptools["package-data"]["sql_eler"])

        installed_root = str(package_dir.parent)
        sys.path.insert(0, installed_root)
        try:
            installed = importlib.import_module("sql_eler")
            self.assertTrue(callable(installed.create_plugin))
            resources = importlib.resources.files("sql_eler")
            self.assertTrue(resources.joinpath("manifest.json").is_file())
            self.assertTrue(resources.joinpath("templates/lab_database_browser.html").is_file())
            self.assertTrue(resources.joinpath("static/lab_database_browser.js").is_file())
        finally:
            sys.path.remove(installed_root)
            for module_name in list(sys.modules):
                if module_name == "sql_eler" or module_name.startswith("sql_eler."):
                    sys.modules.pop(module_name, None)

    def test_disabled_and_missing_catalog_register_no_routes_or_imports(self):
        before = set(sys.modules)
        services = Services()
        disabled_context = Context(services, {"provider": "disabled"})
        plugin = create_plugin(catalog_resolver=catalog_resolver,
                               authorization_request_factory=request_factory)
        plugin.register(disabled_context)
        plugin.initialize(disabled_context)
        self.assertEqual(plugin.status.state, "disabled")
        self.assertEqual(disabled_context.blueprints, [])

        missing_context = Context(services, {"provider": "synthetic"})
        missing = create_plugin(synthetic_factory=adapter_factory,
                                authorization_request_factory=request_factory)
        missing.register(missing_context)
        self.assertEqual(missing.status.reason, "catalog_contract_missing")
        self.assertEqual(missing_context.blueprints, [])
        self.assertNotIn("pymysql", sys.modules)
        self.assertFalse(any(name.startswith("plugins.file") for name in set(sys.modules) - before))

    def test_core_v1_registers_authenticated_synthetic_routes_and_audits(self):
        services = Services()
        context = Context(services, {"provider": "synthetic"})
        plugin = create_plugin(catalog_resolver=catalog_resolver, synthetic_factory=adapter_factory,
                               authorization_request_factory=request_factory)
        plugin.register(context)
        plugin.initialize(context)
        self.assertEqual(plugin.status.state, "ready")
        self.assertEqual(context.permissions, ["databases:view"])
        self.assertEqual(context.menus[0], {
            "key": "sql-eler.database-manager",
            "label": {"pt": "Bases de dados", "en": "Databases"},
            "endpoint": "sql_eler.index", "permission": "databases:view",
        })
        blueprint, options = context.blueprints[0]
        self.assertEqual(options, {"url_prefix": "/dashboard/sql", "permission": "databases:view"})

        app = Flask(__name__)
        app.register_blueprint(blueprint, **{k: v for k, v in options.items() if k != "permission"})
        response = app.test_client().get(f"/dashboard/sql/databases/{DB_ID}/tables")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"tables": ["synthetic_rows"]})
        self.assertTrue(services.authorization.calls)
        self.assertTrue(all(call.permission == "databases:view" for call in services.authorization.calls))
        self.assertEqual(services.audit.events[-1][0], "database_read")
        self.assertEqual(services.audit.events[-1][1]["result"], "success")
        self.assertNotIn("sql", services.audit.events[-1][1])
        self.assertEqual(app.test_client().get("/dashboard/sql/").get_json(),
                         {"databases": [{"id": DB_ID}]})
        plugin.shutdown(context)
        self.assertEqual(plugin.status.state, "stopped")

    def test_wrong_account_delegation_revocation_and_unauthenticated_fail_closed(self):
        services = Services()
        services.client = ClientContext("other-owner", "other-owner", False)
        plugin = create_plugin(catalog_resolver=catalog_resolver, synthetic_factory=adapter_factory,
                               authorization_request_factory=request_factory)
        context = Context(services, {"provider": "synthetic"})
        plugin.register(context)
        access = plugin._authorization
        with self.assertRaises(AuthorizationRequired):
            access.resolve(DB_ID)

        services.client = ClientContext("acct-owner", "delegate-2", True)
        services.identity.identity = Identity(account_id="delegate-2")
        ctx = access.resolve(DB_ID)
        self.assertEqual(ctx.delegation_id, "delegation-1")
        services.delegation.active = False
        self.assertFalse(access(ctx))

        services.delegation.active = True
        services.identity.identity = Identity(authenticated=False)
        self.assertFalse(access(ctx))

    def test_provider_mode_and_core_config_fail_closed_without_external_imports(self):
        services = Services()
        context = Context(services, {"provider": "mariadb", "mariadb_enabled": False})
        plugin = create_plugin(catalog_resolver=catalog_resolver,
                               authorization_request_factory=request_factory)
        plugin.register(context)
        self.assertEqual(plugin.status.state, "ready")
        with self.assertRaises(ReadProviderFailed):
            plugin._service.list_tables(plugin._authorization.resolve(DB_ID))
        self.assertNotIn("pymysql", sys.modules)

        unavailable_context = Context(services, {
            "provider": "mariadb", "mariadb_enabled": True,
            "credential_secret_refs": {"server-lab": "sql-eler.credentials.server-lab"},
            "ca_files": {"server-lab": "C:/backend/ca.crt"},
        })
        unavailable = create_plugin(catalog_resolver=catalog_resolver,
                                    authorization_request_factory=request_factory)
        with self.assertRaises(ProviderConfigurationError):
            unavailable.register(unavailable_context)
        self.assertEqual(unavailable_context.blueprints, [])
        self.assertEqual(unavailable_context.menus, [])
        self.assertNotIn("pymysql", sys.modules)

    def test_protected_credential_file_is_resolved_through_core_secrets_on_demand(self):
        class SecretProvider:
            def __init__(self, secret_path):
                self.secret_path = secret_path
                self.calls = []

            def get_secret(self, name):
                self.calls.append(name)
                return self.secret_path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            credentials = root / "credentials.cnf"
            ca = root / "ca.crt"
            credentials.write_text(
                "[client]\nhost=127.0.0.1\nport=3306\nuser=reader\npassword=synthetic-only\n",
                encoding="utf-8",
            )
            ca.write_text("synthetic CA", encoding="utf-8")
            secrets = SecretProvider(str(credentials))
            source = CoreSecretFileCredentialsProvider(
                secrets, {"server-lab": "sql-eler.credentials.server-lab"},
                {"server-lab": str(ca)}, permission_check=lambda *_a, **_k: True,
            )
            self.assertEqual(secrets.calls, [])
            resolved = source("server-lab")
            self.assertEqual(secrets.calls, ["sql-eler.credentials.server-lab"])
            self.assertEqual(resolved.user, "reader")
            self.assertEqual(resolved.ca_file, str(ca))
            self.assertNotIn("synthetic-only", repr(resolved))

        with self.assertRaises(ProviderConfigurationError):
            CoreSecretFileCredentialsProvider(None, {}, {})

    def test_core_plugin_remains_separate_from_existing_synthetic_sql_api(self):
        # The central branch keeps its G19 synthetic reader as a supported
        # standalone API; plugin packaging must not replace or wrap it.
        from sql_read_adapter import FakeReadOnlySqlAdapter as CentralReader
        reader = CentralReader({"synthetic_rows": {
            "columns": [{"name": "id", "type": "INTEGER"}],
            "rows": [{"id": 7}],
        }})
        self.assertEqual(reader.list_tables(), ("synthetic_rows",))


if __name__ == "__main__":
    unittest.main()
