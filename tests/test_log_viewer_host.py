from __future__ import annotations

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from core.contracts import ClientContext, PluginManifest
from core.log_viewer_host import (
    LogViewerHostConfigurationError,
    LogViewerHostError,
    LogViewerHostPort,
    compose_log_viewer_host_port,
    load_log_viewer_host_config,
    validate_log_viewer_host_config,
)


def host_config(base):
    agents = [{"id": "edge-a", "endpoint": "https://agent-a.internal:9444",
               "ca_file": str(base / "ca.pem"), "client_certificate": str(base / "client.pem"),
               "client_private_key": str(base / "client.key")}]
    sources = []
    for account, suffix in (("account-a", "a"), ("account-b", "b")):
        sources.append({"id": f"{suffix}-access", "account_id": account,
                        "resource_id": f"hosting-{suffix}",
                        "server_resource_id": f"server-{suffix}",
                        "agent_id": "edge-a", "kind": "access", "server": "nginx",
                        "label": f"Access {suffix.upper()}", "status": "active"})
    return validate_log_viewer_host_config({"format": 1, "agents": agents, "sources": sources})


class Identity:
    def __init__(self, role="client"):
        self.role = role
        self.authenticated = True
        self.subject_id = "synthetic-actor"

    def current_identity(self):
        return SimpleNamespace(role=self.role, authenticated=self.authenticated,
                               subject_id=self.subject_id)


class Registry:
    def __init__(self):
        self.objects = {
            "hosting-a": SimpleNamespace(id="hosting-a", type="hosting", account_id="account-a", status="active"),
            "server-a": SimpleNamespace(id="server-a", type="server", account_id="account-a", status="active"),
            "hosting-b": SimpleNamespace(id="hosting-b", type="hosting", account_id="account-b", status="active"),
            "server-b": SimpleNamespace(id="server-b", type="server", account_id="account-b", status="active"),
        }
        self.relations = {"server-a": (self.objects["hosting-a"],),
                          "server-b": (self.objects["hosting-b"],)}
        self.calls = []

    def get(self, resource_id, *, permission, context=None):
        self.calls.append(("get", resource_id, permission, context.access_account_id))
        item = self.objects.get(resource_id)
        return item if item and item.account_id == context.access_account_id else None

    def related(self, resource_id, relation_type, *, permission, context=None):
        self.calls.append(("related", resource_id, relation_type, context.access_account_id))
        if resource_id not in {f"server-{context.access_account_id[-1]}"}:
            return ()
        return self.relations.get(resource_id, ())


class Entitlements:
    def __init__(self):
        self.calls = []

    def limits_for_service(self, key, *, permission, context=None):
        self.calls.append((key, permission, context.access_account_id))
        return {"max_lines": {"value": 50, "unit": "lines"},
                "history_days": {"value": 14, "unit": "days"}}


class Response:
    status_code = 200
    headers = {"Content-Type": "application/json", "Content-Length": "101"}

    def __init__(self, body=None):
        self.body = body or {"entries": [{"timestamp": "2026-11-28T10:00:00Z",
                                          "severity": "info", "status_code": 200,
                                          "message": "synthetic"}],
                             "next_cursor": "x" * 32, "has_more": True}
        self.closed = False

    def iter_content(self, chunk_size):
        yield json.dumps(self.body).encode()

    def close(self):
        self.closed = True


class LogViewerHostTests(unittest.TestCase):
    def test_host_error_reason_is_sanitized(self):
        self.assertEqual(LogViewerHostError("log_viewer_agent_unavailable").code,
                         "log_viewer_agent_unavailable")
        self.assertEqual(LogViewerHostError("token=do-not-log").code,
                         "log_viewer_host_error")

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        base = Path(self.tempdir.name)
        for name in ("ca.pem", "client.pem", "client.key"):
            (base / name).write_text("synthetic", encoding="ascii")
        self.config = host_config(base)
        self.registry = Registry()
        self.identity = Identity()
        self.client = ClientContext("account-a", "account-a", delegated=False)
        self.entitlements = Entitlements()
        self.requests = []
        self.response = Response()

        def transport(url, **kwargs):
            self.requests.append((url, kwargs))
            return self.response

        self.port = LogViewerHostPort(
            config_loader=lambda: self.config, resources=self.registry,
            identity=self.identity, client_context=lambda: self.client,
            account_context=lambda aid: ClientContext(aid, aid, delegated=True),
            entitlements=self.entitlements, transport=transport)

    def test_client_reads_only_owned_source_and_transport_is_fixed_mtls_read(self):
        bundle = self.port.for_plugin("log-viewer")
        self.assertIs(bundle.agent, self.port)
        self.assertIs(bundle.source_registry, self.port)
        with self.assertRaises(PermissionError):
            self.port.for_plugin("sql-manager")
        page = self.port.read_page(resource_id="hosting-a", source_id="a-access",
                                   cursor="x" * 32, max_lines=100,
                                   max_history_days=30)
        self.assertEqual(page["entries"][0]["message"], "synthetic")
        self.assertEqual(len(self.requests), 1)
        url, kwargs = self.requests[0]
        self.assertEqual(url, "https://agent-a.internal:9444/v1/logs/read")
        agent = self.config["agents"]["edge-a"]
        self.assertEqual(kwargs["cert"], (agent["client_certificate"], agent["client_private_key"]))
        self.assertEqual(kwargs["verify"], agent["ca_file"])
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["json"]["max_lines"], 50)
        self.assertEqual(kwargs["json"]["max_history_days"], 14)
        self.assertEqual(kwargs["json"]["resource_id"], "hosting-a")
        self.assertTrue(self.response.closed)
        self.assertEqual([call[1] for call in self.registry.calls if call[0] == "get"],
                         ["hosting-a", "server-a"])

    def test_a_cannot_access_b_source_even_on_the_same_agent(self):
        with self.assertRaises(PermissionError):
            self.port.read_page(resource_id="hosting-b", source_id="b-access")
        self.assertEqual(self.requests, [])
        self.assertEqual(self.port.sources_for_resource(self.registry.objects["hosting-a"])[0]["id"],
                         "a-access")
        self.assertEqual(self.port.sources_for_resource(self.registry.objects["hosting-b"])[0]["id"],
                         "b-access")

    def test_foreign_server_relation_is_denied_before_upstream(self):
        self.registry.relations["server-a"] = (self.registry.objects["hosting-b"],)
        with self.assertRaises(PermissionError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access")
        self.assertEqual(self.requests, [])

    def test_superadmin_must_supply_live_core_resolved_account_context(self):
        self.identity.role = "superadmin"
        with self.assertRaises(PermissionError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access")
        ctx_a = ClientContext("account-a", "account-a", delegated=True)
        page = self.port.read_page(resource_id="hosting-a", source_id="a-access",
                                   account_context=ctx_a)
        self.assertEqual(page["entries"][0]["status_code"], 200)
        self.assertEqual(self.requests[-1][1]["json"]["account_id"], "account-a")

    def test_cross_account_selected_context_and_missing_entitlement_fail_closed(self):
        self.identity.role = "superadmin"
        ctx_b = ClientContext("account-b", "account-b", delegated=True)
        with self.assertRaises(PermissionError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access",
                                account_context=ctx_b)
        self.assertEqual(self.requests, [])
        self.entitlements.limits_for_service = lambda *a, **k: {}
        with self.assertRaises(PermissionError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access")
        self.assertEqual(self.requests, [])

    def test_invalid_remote_response_and_http_redirect_are_rejected(self):
        self.response = Response({"entries": [], "next_cursor": None,
                                  "has_more": False, "path": "/etc/passwd"})
        with self.assertRaises(LogViewerHostError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access")

    def test_remote_response_rows_and_cursor_contract_are_strict(self):
        self.response = Response({"entries": [{"timestamp": "2026-11-28T00:00:00Z",
            "severity": [], "status_code": None, "message": "safe"}],
            "next_cursor": None, "has_more": False})
        with self.assertRaises(LogViewerHostError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access")
        self.response = Response({"entries": [], "next_cursor": None, "has_more": True})
        with self.assertRaises(LogViewerHostError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access")
        self.port._transport = lambda *_a, **_kw: SimpleNamespace(
            status_code=302, headers={}, close=lambda: None)
        with self.assertRaises(LogViewerHostError):
            self.port.read_page(resource_id="hosting-a", source_id="a-access")

    def test_host_config_rejects_arbitrary_path_http_and_ambiguous_binding(self):
        raw = {"format": 1, "agents": [dict(self.config["agents"]["edge-a"], id="edge-a")],
               "sources": []}
        raw["agents"][0]["endpoint"] = "https://8.8.8.8:9444"
        with self.assertRaises(LogViewerHostConfigurationError):
            validate_log_viewer_host_config(raw)
        raw["agents"][0]["endpoint"] = "http://agent:9444"
        with self.assertRaises(LogViewerHostConfigurationError):
            validate_log_viewer_host_config(raw)
        raw["agents"][0]["endpoint"] = "https://agent:9444"
        raw["sources"] = [dict(self.config["sources"][0]), dict(self.config["sources"][0])]
        with self.assertRaises(LogViewerHostConfigurationError):
            validate_log_viewer_host_config(raw)
        raw["sources"] = [dict(self.config["sources"][0], path="/etc/passwd")]
        with self.assertRaises(LogViewerHostConfigurationError):
            validate_log_viewer_host_config(raw)

    def test_host_composition_uses_server_manager_registry_contract_without_plugin_import(self):
        base = Path(self.tempdir.name)
        config_path = base / "log-viewer-host.json"
        raw = {"format": 1,
               "agents": [{"id": "edge-a", "endpoint": "https://agent-a.internal:9444",
                           "ca_file": str(base / "ca.pem"),
                           "client_certificate": str(base / "client.pem"),
                           "client_private_key": str(base / "client.key")}],
               "sources": [dict(self.config["sources"][0])]}
        config_path.write_text(json.dumps(raw), encoding="utf-8")
        log_manifest = PluginManifest(
            name="log-viewer", version="0.1.0", entrypoint="log_viewer:create_plugin",
            permissions=("log-viewer:view",), services=("log-viewer.logs",),
            resource_registry_version=1,
            resource_types=({"id": "hosting", "version": "1.0.0", "metadata": {}},),
            resource_relations=())
        servers_manifest = SimpleNamespace(
            name="servers-manager", resource_types=({"id": "server", "version": "1.0.0",
                                                       "metadata": {}},),
            resource_relations=({"id": "servers-manager.server.hosts_hosting",
                                 "source_type": "server", "target_type": "hosting"},))
        log_source = SimpleNamespace(
            manifest=log_manifest,
            port_keys=("log-viewer", "core.account_context", "core.account_directory",
                       "core.service_entitlements"),
            resource_read_types=("hosting",), resource_read_relations=())
        servers_source = SimpleNamespace(manifest=servers_manifest)

        class RegistryFactory:
            def __init__(self):
                self.kwargs = None

            def for_plugin(self, plugin_id, manifest, **kwargs):
                self.kwargs = (plugin_id, manifest, kwargs)
                return Registry()

        class EntitlementFactory:
            def for_plugin(self, plugin_id, permissions):
                self.args = (plugin_id, tuple(permissions))
                return Entitlements()

        registries, entitlements = RegistryFactory(), EntitlementFactory()
        port = compose_log_viewer_host_port(
            base, approved_sources=(log_source, servers_source),
            resource_registry=registries, identity=self.identity,
            client_context=lambda: self.client,
            account_context=lambda aid: ClientContext(aid, aid, delegated=True),
            authorization=object(), service_entitlements=entitlements,
            active_plugin=lambda _plugin_id: True, transport=lambda *_a, **_kw: self.response)
        self.assertIsNotNone(port)
        plugin_id, scoped_manifest, kwargs = registries.kwargs
        self.assertEqual(plugin_id, "log-viewer")
        self.assertEqual(kwargs["readable_types"], ("hosting", "server"))
        self.assertEqual(kwargs["readable_relations"], ("servers-manager.server.hosts_hosting",))
        self.assertIn("server", {item["id"] for item in scoped_manifest.resource_types})
        self.assertEqual(entitlements.args, ("log-viewer", ("log-viewer:view",)))

    def test_missing_host_config_keeps_optional_port_unavailable(self):
        self.assertIsNone(load_log_viewer_host_config(Path(self.tempdir.name)))

    def tearDown(self):
        self.tempdir.cleanup()


if __name__ == "__main__":
    unittest.main()
