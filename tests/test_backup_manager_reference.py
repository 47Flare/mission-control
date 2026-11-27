import io
import sys
import types
import unittest
import zipfile
from dataclasses import dataclass
from pathlib import Path
from importlib.util import module_from_spec, spec_from_file_location
import importlib

from flask import Flask, abort, request
from jinja2 import ChoiceLoader, FileSystemLoader

# The production SDK is supplied by the modular host, so the legacy-base test
# harness provides its public request value object without importing host code.
_previous_core = sys.modules.get("core")
_previous_contracts = sys.modules.get("core.contracts")
core = types.ModuleType("core")
core.__path__ = []
contracts = types.ModuleType("core.contracts")

@dataclass
class AuthorizationRequest:
    identity: object
    permission: str
    client: object = None
    hosting: object = None
    resource_id: str = None

contracts.AuthorizationRequest = AuthorizationRequest
sys.modules.setdefault("core", core)
sys.modules["core.contracts"] = contracts

REFERENCE_ROOT = Path(__file__).resolve().parents[2] / "mc-backup-01" / "backup_manager"
legacy = types.ModuleType("backup_manager_reference")
legacy.__path__ = [str(REFERENCE_ROOT)]
sys.modules["backup_manager_reference"] = legacy
contracts_spec = spec_from_file_location(
    "backup_manager_reference.contracts", REFERENCE_ROOT / "contracts.py")
contracts_module = module_from_spec(contracts_spec)
sys.modules[contracts_spec.name] = contracts_module
contracts_spec.loader.exec_module(contracts_module)
plugin_spec = spec_from_file_location(
    "backup_manager_reference.plugin", REFERENCE_ROOT / "plugin.py")
plugin_module = module_from_spec(plugin_spec)
sys.modules[plugin_spec.name] = plugin_module
plugin_spec.loader.exec_module(plugin_module)
BackupManagerPlugin = plugin_module.BackupManagerPlugin

# Keep the legacy harness local to this module.  Replacing the process-wide
# modular Core contracts breaks tests that exercise the current Registry.
if _previous_contracts is None:
    sys.modules.pop("core.contracts", None)
else:
    sys.modules["core.contracts"] = _previous_contracts
if _previous_core is None:
    sys.modules.pop("core", None)
else:
    sys.modules["core"] = _previous_core


@dataclass
class Identity:
    subject_id: str
    role: str = "client"
    authenticated: bool = True


@dataclass
class Client:
    owner_account_id: str
    access_account_id: str
    delegated: bool = False


@dataclass
class Hosting:
    hosting_id: str
    owner_account_id: str


class Authorization:
    def __init__(self):
        self.allowed = True

    def authorize(self, _request):
        return types.SimpleNamespace(allowed=self.allowed)


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class SyntheticBackup:
    def list_sites(self, scope):
        return [self._site(scope.owner_account_id)]

    def get_site(self, scope, site_id):
        if site_id != "site-" + scope.owner_account_id:
            return None
        return self._site(scope.owner_account_id)

    def _site(self, account):
        return {"id": "site-" + account, "owner_account_id": account,
                "domain": account + ".example.test", "backup_files": True,
                "backup_database": True}

    def iter_site_files(self, scope, site_id):
        assert site_id == "site-" + scope.owner_account_id
        return [("index.html", b"synthetic site"), ("assets/app.js", b"synthetic js")]

    def database_dump(self, scope, site_id):
        assert site_id == "site-" + scope.owner_account_id
        return ("database-" + scope.owner_account_id, b"CREATE TABLE synthetic(id INTEGER);\n")


class SyntheticAdmin:
    def __init__(self):
        self.saved = None

    def list_sites(self):
        return [{"id": "site-acct-a", "account_id": "acct-a", "service_id": "svc-web",
                 "domain": "acct-a.example.test", "hosting_name": "synthetic-host",
                 "database_label": "synthetic-db", "backup_files": True,
                 "backup_database": True, "password": "must-not-render"}]

    def set_eligibility(self, site_id, *, files, database):
        self.saved = (site_id, files, database)
        return {"account_id": "acct-a", "service_id": "svc-web"}

    def history(self, limit=100):
        return [{"created_at": "synthetic-time", "account_id": "acct-a", "site_id": "site-acct-a",
                 "status": "complete", "artifact_id": "random-handle", "sql": "must-not-render"}][:limit]


class BackupManagerTests(unittest.TestCase):
    def setUp(self):
        self.identity = Identity("client-a")
        self.client = Client("acct-a", "acct-a")
        self.authorization = Authorization()
        self.audit = Audit()
        self.ports = {"backup": SyntheticBackup(), "backup_admin": SyntheticAdmin()}
        self.services = types.SimpleNamespace(
            identity=types.SimpleNamespace(current_identity=lambda: self.identity),
            authorization=self.authorization,
            client_context=lambda: self.client,
            hosting_context=lambda ident: Hosting(ident, self.client.owner_account_id),
            plugin_ports=self.ports, audit=self.audit)
        self.app = Flask(__name__, template_folder=str(REFERENCE_ROOT / "templates"))
        self.app.jinja_loader = ChoiceLoader([
            self.app.jinja_loader,
            FileSystemLoader(str(REFERENCE_ROOT.parent / "templates")),
        ])
        self.app.secret_key = "synthetic-test-only"
        self.app.jinja_env.globals["core_csrf_token"] = lambda: "synthetic-csrf"
        self.plugin = BackupManagerPlugin()
        self.policies = {}

        class Context:
            services = self.services
            def add_blueprint(inner, bp, *, policies):
                self.policies.update(policies)
                self.app.register_blueprint(bp)
            def add_menu_item(inner, _item):
                pass

        self.plugin.register(Context())

        @self.app.before_request
        def host_security_boundary():
            rule = next((r for r in self.app.url_map.iter_rules()
                         if r.endpoint == request.endpoint), None)
            if not rule:
                return
            policy = self.policies.get(request.endpoint.rsplit(".", 1)[-1], {})
            permission = policy.get(request.method)
            if not permission or not self.authorization.allowed:
                abort(403)
            if request.method == "POST" and request.headers.get("X-CSRF-Token") != "synthetic-csrf":
                abort(400)

        self.http = self.app.test_client()

    def tearDown(self):
        self.plugin.shutdown(None)

    def post_backup(self, site_id="site-acct-a"):
        return self.http.post("/dashboard/client/backups/" + site_id,
                              headers={"X-CSRF-Token": "synthetic-csrf"})

    def test_synthetic_client_receives_valid_site_and_sql_zip(self):
        response = self.http.get("/dashboard/client/backups")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"acct-a.example.test", response.data)
        created = self.post_backup()
        self.assertEqual(created.status_code, 201)
        download = self.http.get(created.json["download"])
        self.assertEqual(download.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(download.data)) as archive:
            self.assertEqual(set(archive.namelist()), {
                "site/index.html", "site/assets/app.js", "database/database-acct-a.sql"})
            self.assertIn(b"CREATE TABLE", archive.read("database/database-acct-a.sql"))
        self.assertEqual(self.http.get(created.json["download"]).status_code, 404)
        self.assertIn("backup.created", [event for event, _ in self.audit.events])

    def test_foreign_account_cannot_use_another_clients_artifact(self):
        created = self.post_backup()
        self.assertEqual(created.status_code, 201)
        self.client = Client("acct-b", "acct-b")
        self.identity = Identity("client-b")
        response = self.http.get(created.json["download"])
        self.assertEqual(response.status_code, 404)

    def test_forged_foreign_site_and_missing_csrf_are_denied(self):
        self.assertIn(self.post_backup("site-acct-b").status_code, (403, 404))
        response = self.http.post("/dashboard/client/backups/site-acct-a")
        self.assertEqual(response.status_code, 400)

    def test_revoked_authorization_blocks_download(self):
        created = self.post_backup()
        self.assertEqual(created.status_code, 201)
        self.authorization.allowed = False
        self.assertEqual(self.http.get(created.json["download"]).status_code, 403)

    def test_unsafe_archive_path_is_rejected(self):
        self.ports["backup"].iter_site_files = lambda *_: [("../other-account.sql", b"x")]
        self.assertEqual(self.post_backup().status_code, 400)

    def test_expiry_cleanup_releases_artifact_buffer(self):
        created = self.post_backup()
        self.assertEqual(created.status_code, 201)
        artifact_id = created.json["id"]
        with self.plugin._lock:
            self.plugin._artifacts[artifact_id] = (
                *self.plugin._artifacts[artifact_id][:2], 0,
                self.plugin._artifacts[artifact_id][3])
            buffer = self.plugin._artifacts[artifact_id][3]
            self.plugin._cleanup()
        self.assertTrue(buffer.closed)
        self.assertNotIn(artifact_id, self.plugin._artifacts)

    def test_admin_inventory_history_and_eligibility_are_account_service_scoped(self):
        self.plugin._admin = self.ports["backup_admin"]
        self.identity = Identity("admin", "superadmin")
        page = self.http.get("/dashboard/admin/backups")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"synthetic-db", page.data)
        self.assertNotIn(b"must-not-render", page.data)
        changed = self.http.post("/dashboard/admin/backups/site-acct-a/eligibility",
                                 data={"files": "1", "account_id": "acct-b",
                                       "service_id": "svc-foreign"},
                                 headers={"X-CSRF-Token": "synthetic-csrf"})
        self.assertEqual(changed.status_code, 204)
        self.assertEqual(self.ports["backup_admin"].saved, ("site-acct-a", True, False))


if __name__ == "__main__":
    unittest.main()
