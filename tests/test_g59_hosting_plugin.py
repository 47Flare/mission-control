"""G59 tests for the standalone Hosting plugin and its Core capability."""
import ast
import json
import os
from pathlib import Path
import tomllib
import unittest

from flask import Flask, session

if os.environ.get("FLAREBO_LAB") != "1":
    raise RuntimeError("Tests require FLAREBO_LAB=1")


ROOT = Path(__file__).resolve().parents[1]
HOSTING_ID = "a" * 32
OTHER_ID = "b" * 32


class _Identity:
    def current_identity(self):
        from core.contracts import Identity
        subject = session.get("subject")
        if not subject:
            return None
        return Identity(subject, session.get("account_id"),
                        session.get("role", "client"))


class _Authorization:
    def __init__(self, allow=True):
        self.allow = allow
        self.requests = []

    def authorize(self, request):
        from core.contracts import AuthorizationDecision
        self.requests.append(request)
        configured = self.allow() if callable(self.allow) else self.allow
        allowed = configured and request.permission == "hosting:view"
        if request.hosting is not None:
            allowed = allowed and request.hosting.owner_account_id == "account-a"
        return AuthorizationDecision(allowed)


class _Audit:
    def emit(self, _event, _fields):
        return None


class _HostingPort:
    def __init__(self, on_read=None):
        self.list_calls = 0
        self.detail_calls = []
        self.detail_record = None
        self.list_records = []
        self.on_read = on_read

    def list_for_current_account(self, scope):
        self.list_calls += 1
        if self.on_read:
            self.on_read()
        return [item for item in self.list_records
                if item.get("owner_account_id") == scope.owner_account_id]

    def get_for_current_account(self, scope, hosting_id):
        self.detail_calls.append(hosting_id)
        if self.on_read:
            self.on_read()
        record = self.detail_record
        if (record is None or record.get("id") != hosting_id
                or record.get("owner_account_id") != scope.owner_account_id):
            return None
        return record


class G59HostingPluginTests(unittest.TestCase):
    def make_app(self, port=None, *, allow=True):
        from core.contracts import CoreServices, PluginManifest
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager, PluginSource
        from hosting_plugin import create_plugin

        self.port = port if port is not None else _HostingPort()
        self.authorization = _Authorization(allow=allow)
        services = CoreServices(
            identity=_Identity(), authorization=self.authorization, audit=_Audit(),
            client_context=self._client_context,
            hosting_context=self._hosting_context,
            plugin_ports={"hosting": self.port},
        )
        app = Flask(
            "g59-hosting-plugin-test",
            template_folder=str(ROOT / "templates"),
        )
        app.secret_key = "synthetic-g59-hosting-plugin-test-key"
        app.config.update(TESTING=True)
        manager = PluginManager(
            app, services, trusted_plugins={"hosting"}, csrf_protector=SessionCSRF())
        manager.discover((PluginSource(
            manifest=PluginManifest(
                name="hosting", version="1.0.0",
                entrypoint="hosting_plugin:create_plugin",
                dependencies=(),
            ),
            loader=create_plugin,
            port_keys=("hosting",),
        ),))
        manager.activate({"hosting"})
        self.manager = manager
        return app

    @staticmethod
    def _hosting_context(hosting_id):
        from core.contracts import HostingContext
        if hosting_id != HOSTING_ID or not session.get("account_id"):
            return None
        return HostingContext(hosting_id, str(session["account_id"]))

    @staticmethod
    def _client_context():
        from core.contracts import ClientContext
        account = session.get("account_id")
        if not account:
            return None
        return ClientContext(str(account), str(account), False)

    @staticmethod
    def _record(ident=HOSTING_ID, **extra):
        return {
            "id": ident,
            "owner_account_id": "account-a",
            "domain": "loja.example",
            "site_type": "configured",
            "php_version": "8.2",
            "size_bytes": 2048,
            "nginx_active": True,
            "php_active": True,
            "php_configured": True,
            **extra,
        }

    @staticmethod
    def _sign_in(client, account="account-a", role="client"):
        with client.session_transaction() as state:
            state.update(subject="synthetic-client", account_id=account, role=role)

    def test_plugin_registers_only_scoped_read_routes_and_core_menu(self):
        app = self.make_app()
        routes = {(rule.rule, rule.endpoint, frozenset(rule.methods))
                  for rule in app.url_map.iter_rules()
                  if rule.endpoint.startswith("hosting_plugin.")}
        self.assertEqual(
            routes,
            {
                ("/dashboard/client/hosting", "hosting_plugin.client_list",
                 frozenset({"GET", "HEAD", "OPTIONS"})),
                ("/dashboard/client/hosting/<hosting_id>", "hosting_plugin.client_detail",
                 frozenset({"GET", "HEAD", "OPTIONS"})),
            },
        )
        self.assertEqual(self.manager.states["hosting"], "enabled")
        self.assertEqual(Path(app.blueprints["hosting_plugin"].root_path).resolve(),
                         (ROOT / "hosting_plugin").resolve())
        self.assertEqual(self.manager.permissions, {"hosting:view"})
        self.assertEqual(self.manager.menus[0]["endpoint"], "hosting_plugin.client_list")
        self.assertEqual(self.manager.menus[0]["permission"], "hosting:view")

    def test_list_and_detail_render_only_allowlisted_synthetic_fields(self):
        port = _HostingPort()
        port.list_records = [self._record(
            owner="private-owner", root="/private/path", database="private-db")]
        port.detail_record = {
            **self._record(owner="private-owner", root="/private/path",
                           database="private-db"),
            "collected_at": "2026-01-15T12:00:00+00:00",
            "server_name": "Synthetic node",
        }
        app = self.make_app(port)
        client = app.test_client()
        self._sign_in(client)

        listing = client.get("/dashboard/client/hosting")
        detail = client.get(f"/dashboard/client/hosting/{HOSTING_ID}")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(detail.status_code, 200)
        self.assertIn("loja.example", listing.get_data(as_text=True))
        self.assertIn("loja.example", detail.get_data(as_text=True))
        for response in (listing, detail):
            body = response.get_data(as_text=True)
            self.assertNotIn("private-owner", body)
            self.assertNotIn("/private/path", body)
            self.assertNotIn("private-db", body)
        self.assertEqual(port.detail_calls, [HOSTING_ID])
        self.assertEqual(self.authorization.requests[0].permission, "hosting:view")
        self.assertEqual(self.authorization.requests[-2].permission, "hosting:view")
        self.assertEqual(self.authorization.requests[-2].hosting.owner_account_id,
                         "account-a")

    def test_revocation_during_inflight_read_discards_result(self):
        allowed = {"value": True}
        port = _HostingPort(on_read=lambda: allowed.update(value=False))
        port.detail_record = {
            **self._record(), "collected_at": "2026-01-15T12:00:00+00:00",
            "server_name": "Synthetic node",
        }
        app = self.make_app(port)
        self.authorization.allow = lambda: allowed["value"]
        client = app.test_client()
        self._sign_in(client)

        response = client.get(f"/dashboard/client/hosting/{HOSTING_ID}")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("loja.example", response.get_data(as_text=True))
        self.assertEqual(len(self.authorization.requests), 3)

    def test_account_switch_during_read_does_not_switch_scope(self):
        port = _HostingPort(on_read=lambda: session.__setitem__("account_id", "account-b"))
        port.detail_record = {
            **self._record(), "collected_at": "2026-01-15T12:00:00+00:00",
            "server_name": "Synthetic node",
        }
        app = self.make_app(port)
        client = app.test_client()
        self._sign_in(client)

        response = client.get(f"/dashboard/client/hosting/{HOSTING_ID}")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("loja.example", response.get_data(as_text=True))
        self.assertEqual(port.detail_calls, [HOSTING_ID])

    def test_mis_scoped_provider_result_is_not_rendered(self):
        class UnscopedPort(_HostingPort):
            def list_for_current_account(self, _scope):
                self.list_calls += 1
                return [G59HostingPluginTests._record(
                    owner_account_id="account-b", domain="foreign.synthetic.example")]

            def get_for_current_account(self, _scope, _hosting_id):
                self.detail_calls.append(HOSTING_ID)
                return {
                    **G59HostingPluginTests._record(
                        owner_account_id="account-b", domain="foreign.synthetic.example"),
                    "collected_at": "2026-01-15T12:00:00+00:00",
                    "server_name": "Synthetic node",
                }

        app = self.make_app(UnscopedPort())
        client = app.test_client()
        self._sign_in(client)

        listing = client.get("/dashboard/client/hosting")
        detail = client.get(f"/dashboard/client/hosting/{HOSTING_ID}")
        self.assertEqual(listing.status_code, 503)
        self.assertEqual(detail.status_code, 503)
        self.assertNotIn("foreign.synthetic.example", listing.get_data(as_text=True))
        self.assertNotIn("foreign.synthetic.example", detail.get_data(as_text=True))

    def test_authorization_authority_failure_during_read_denies(self):
        allowed = {"value": True}
        port = _HostingPort(on_read=lambda: allowed.update(value=False))
        port.list_records = [self._record()]
        app = self.make_app(port)
        self.authorization.allow = lambda: allowed["value"]
        client = app.test_client()
        self._sign_in(client)

        response = client.get("/dashboard/client/hosting")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("loja.example", response.get_data(as_text=True))

    def test_host_context_resolver_denies_foreign_id_before_port_call(self):
        port = _HostingPort()
        app = self.make_app(port)
        client = app.test_client()
        self._sign_in(client)
        response = client.get(f"/dashboard/client/hosting/{OTHER_ID}")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(port.detail_calls, [])

    def test_port_rechecks_scope_after_core_hosting_context(self):
        port = _HostingPort()
        app = self.make_app(port)
        client = app.test_client()
        self._sign_in(client)
        # Simulate a revocation between the Core context/authorization check
        # and the host-owned data capability call.
        response = client.get(f"/dashboard/client/hosting/{HOSTING_ID}")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(port.detail_calls, [HOSTING_ID])

    def test_authorization_denial_prevents_capability_calls(self):
        port = _HostingPort()
        port.list_records = [self._record()]
        app = self.make_app(port, allow=False)
        client = app.test_client()
        self._sign_in(client)
        response = client.get("/dashboard/client/hosting")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(port.list_calls, 0)

    def test_superadmin_is_not_treated_as_client_by_hosting_views(self):
        port = _HostingPort()
        app = self.make_app(port)
        client = app.test_client()
        self._sign_in(client, account=None, role="superadmin")
        response = client.get("/dashboard/client/hosting")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(port.list_calls, 0)

    def test_missing_or_incomplete_capability_fails_before_routes_are_exposed(self):
        from core.contracts import CoreServices, PluginManifest
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager, PluginSource
        from hosting_plugin import create_plugin

        class IncompletePort:
            def list_for_current_account(self, _scope):
                return ()

        for index, ports in enumerate(({}, {"hosting": IncompletePort()})):
            with self.subTest(ports=tuple(ports)):
                services = CoreServices(
                    identity=_Identity(), authorization=_Authorization(), audit=_Audit(),
                    hosting_context=G59HostingPluginTests._hosting_context,
                    plugin_ports=ports,
                )
                app = Flask(f"g59-hosting-no-port-{index}")
                app.secret_key = "synthetic-g59-empty-port-test-key-long"
                manager = PluginManager(
                    app, services, trusted_plugins={"hosting"},
                    csrf_protector=SessionCSRF())
                manager.discover((PluginSource(
                    PluginManifest("hosting", "1.0.0", "hosting_plugin:create_plugin"),
                    create_plugin, port_keys=("hosting",),
                ),))
                manager.activate({"hosting"})
                self.assertEqual(manager.states["hosting"], "failed")
                self.assertFalse(any(rule.endpoint.startswith("hosting_plugin.")
                                    for rule in app.url_map.iter_rules()))

    def test_missing_core_hosting_context_resolver_fails_closed(self):
        from core.contracts import CoreServices, PluginManifest
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager, PluginSource
        from hosting_plugin import create_plugin

        services = CoreServices(
            identity=_Identity(), authorization=_Authorization(), audit=_Audit(),
            plugin_ports={"hosting": _HostingPort()},
        )
        app = Flask("g59-hosting-no-context")
        app.secret_key = "synthetic-g59-empty-port-test-key-long"
        manager = PluginManager(
            app, services, trusted_plugins={"hosting"}, csrf_protector=SessionCSRF())
        manager.discover((PluginSource(
            PluginManifest("hosting", "1.0.0", "hosting_plugin:create_plugin"),
            create_plugin, port_keys=("hosting",),
        ),))
        manager.activate({"hosting"})
        self.assertEqual(manager.states["hosting"], "failed")
        self.assertFalse(any(rule.endpoint.startswith("hosting_plugin.")
                            for rule in app.url_map.iter_rules()))

    def test_source_has_no_forbidden_legacy_imports(self):
        forbidden = {"auth", "clients", "hosting", "legacy_dashboard_composition"}
        for source in (ROOT / "hosting_plugin").glob("*.py"):
            tree = ast.parse(source.read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".", 1)[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".", 1)[0])
            self.assertFalse(forbidden & imported, source.name)

    def test_distribution_metadata_matches_core_manifest(self):
        manifest = json.loads(
            (ROOT / "hosting_plugin" / "manifest.json").read_text(encoding="utf-8"))
        project = tomllib.loads(
            (ROOT / "hosting_plugin" / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "hosting")
        self.assertEqual(manifest["version"], project["project"]["version"])
        self.assertEqual(manifest["api_min"], "1.1.0")
        self.assertEqual(manifest["api_max"], "1.1.0")
        self.assertEqual(manifest["dependencies"], [])
        self.assertEqual(manifest["entrypoint"],
                         project["project"]["entry-points"][
                             "47flare.core.plugins"]["hosting"])
        self.assertIn("tzdata>=2024.1", project["project"]["dependencies"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
