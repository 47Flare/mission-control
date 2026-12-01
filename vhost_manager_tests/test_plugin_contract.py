import json
import sys
import unittest
from importlib.resources import files
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

from vhost_manager import create_plugin
from vhost_manager.plugin import ACTION_ID, PERMISSION, SNAPSHOT_PORT, _action_result
from vhost_manager import ConfigSnapshot, SnapshotFile
# Load only the protocol-neutral Core contract modules. The normal ``core``
# package initializer also imports Flask, which this isolated plugin suite does
# not need as a dependency.
if "core" not in sys.modules:
    core_namespace = ModuleType("core")
    core_namespace.__path__ = [str(Path(__file__).resolve().parents[1] / "core")]
    sys.modules["core"] = core_namespace

from core.assistant_actions import ActionDenied, AssistantActionBroker, parse_assistant_action
from core.contracts import AuthorizationDecision, ClientContext, Identity


class PluginContractTests(unittest.TestCase):
    def test_manifest_matches_package_and_does_not_claim_site_resource(self):
        manifest = json.loads(files("vhost_manager").joinpath("manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "vhost-manager")
        self.assertEqual(manifest["api_min"], "1.1.0")
        self.assertEqual(manifest["api_max"], "1.1.0")
        self.assertEqual(manifest["resource_registry"], {"version": 1, "types": [], "relations": []})
        self.assertEqual(manifest["permissions"], [PERMISSION])
        self.assertEqual(len(manifest["assistant_actions"]), 1)
        action = manifest["assistant_actions"][0]
        self.assertEqual(action["id"], ACTION_ID)
        self.assertEqual(action["capability"], PERMISSION)
        self.assertEqual((action["scope"], action["resource_type"]), ("resource", "server"))
        self.assertEqual((action["effect"], action["risk"], action["confirmation_required"]),
                         ("read", "medium", False))
        self.assertEqual(action["parameters"]["required"], ["config_format"])
        self.assertEqual(manifest["services"], [])
        self.assertEqual(manifest["resource_registry"]["types"], [])
        self.assertFalse(any(item["effect"] == "write"
                             for item in manifest["assistant_actions"]))
        self.assertEqual(manifest["services"], [])
        self.assertEqual(manifest["resource_registry"]["types"], [])
        self.assertFalse(any(item["effect"] == "write"
                             for item in manifest["assistant_actions"]))

    def test_registration_only_stages_the_declared_read_action(self):
        plugin = create_plugin()
        registration = Mock()
        registration.services.plugin_ports = {}
        registration.resources = None
        registration.register_assistant_action.return_value = True
        self.assertTrue(plugin.register(registration))
        registration.register_assistant_action.assert_called_once()
        self.assertEqual(registration.register_assistant_action.call_args.args[0], ACTION_ID)
        handler = registration.register_assistant_action.call_args.args[1]
        self.assertTrue(callable(handler))
        marker = object()
        self.assertIsNone(plugin.initialize(marker))
        self.assertIsNone(plugin.shutdown(marker))

    def test_action_uses_opaque_server_resource_and_returns_sanitized_observations(self):
        resource_id = "res_synthetic_123"

        class Resources:
            def __init__(self):
                self.calls = []

            def get(self, ident, *, permission):
                self.calls.append((ident, permission))
                return SimpleNamespace(type="server") if ident == resource_id else None

        class Provider:
            def __init__(self):
                self.calls = []

            def read_snapshot(self, server_ref, config_format):
                self.calls.append((server_ref, config_format))
                return ConfigSnapshot(
                    "synthetic-snapshot", server_ref, "fixture-provider", config_format,
                    "2026-12-01T10:00:00Z", (SnapshotFile(
                        "/etc/nginx/site.conf",
                        "http { server { listen 8080; server_name example.test; root /srv/www/example; } }\n"),))

        resources, provider = Resources(), Provider()
        registration = Mock()
        registration.services.plugin_ports = {SNAPSHOT_PORT: provider}
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        self.assertTrue(create_plugin().register(registration))
        handler = registration.register_assistant_action.call_args.args[1]
        output = handler(parameters={"config_format": "nginx"}, principal=None,
                         resource_id=resource_id, idempotency_key="synthetic_request_0001")

        self.assertEqual(resources.calls, [(resource_id, PERMISSION)])
        self.assertEqual(provider.calls, [(resource_id, "nginx")])
        self.assertEqual(output["virtual_hosts"][0]["hostnames"], ["example.test"])
        self.assertEqual(output["virtual_hosts"][0]["listeners"], ["8080"])
        self.assertNotIn("/etc/nginx/site.conf", repr(output))
        self.assertNotIn("/srv/www/example", repr(output))

    def test_action_fails_closed_before_snapshot_read_for_wrong_resource_or_missing_port(self):
        resource_id = "res_synthetic_123"

        class Resources:
            def __init__(self, resource_type):
                self.resource_type = resource_type

            def get(self, _ident, *, permission):
                self.asserted_permission = permission
                return SimpleNamespace(type=self.resource_type)

        provider = Mock()
        for resource_type, candidate_provider, error in (
                ("hosting", provider, "server_resource_unavailable"),
                ("server", None, "snapshot_provider_unavailable")):
            registration = Mock()
            registration.services.plugin_ports = ({SNAPSHOT_PORT: candidate_provider}
                                                    if candidate_provider is not None else {})
            registration.resources = Resources(resource_type)
            create_plugin().register(registration)
            handler = registration.register_assistant_action.call_args.args[1]
            with self.assertRaisesRegex(RuntimeError, error):
                handler(parameters={"config_format": "nginx"}, principal=None,
                         resource_id=resource_id, idempotency_key="synthetic_request_0001")
        provider.read_snapshot.assert_not_called()

    def test_core_action_broker_discovers_and_invokes_only_authorized_server_scope(self):
        manifest = json.loads(files("vhost_manager").joinpath("manifest.json").read_text(encoding="utf-8"))
        action = parse_assistant_action(
            manifest["assistant_actions"][0], plugin_id=manifest["name"],
            plugin_permissions=tuple(manifest["permissions"]))
        resource_id = "res_synthetic_123"

        class Authorization:
            def __init__(self):
                self.requests = []

            def authorize(self, request):
                self.requests.append(request)
                return AuthorizationDecision(allowed=True)

        class Audit:
            def __init__(self):
                self.events = []

            def emit(self, event, fields):
                self.events.append((event, dict(fields)))

        resources = Mock()
        resources.get.return_value = SimpleNamespace(type="server")
        provider = Mock()
        provider.read_snapshot.return_value = ConfigSnapshot(
            "synthetic-snapshot", resource_id, "fixture-provider", "caddyfile",
            "2026-12-01T10:00:00Z", (SnapshotFile(
                "/etc/caddy/Caddyfile", "app.test { reverse_proxy 127.0.0.1:8080 }\n"),))
        registration = Mock()
        registration.services.plugin_ports = {SNAPSHOT_PORT: provider}
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        create_plugin().register(registration)
        handler = registration.register_assistant_action.call_args.args[1]

        auth, audit = Authorization(), Audit()
        broker = AssistantActionBroker(
            actions={action.id: action}, handlers={action.id: handler},
            plugin_states={manifest["name"]: "enabled"},
            identity=lambda: Identity("synthetic-actor", "account-a", "client"),
            client_context=lambda: ClientContext("account-a", "account-a"),
            authorization=auth, audit=audit,
            resource_check=lambda kind, ident, _client: kind == "server" and ident == resource_id,
            resources_for_action=lambda _action, _client: (resource_id,),
            availability_check=lambda _action, _client: True,
            audit_reference=lambda _value: "synthetic-pseudonym")

        available = broker.discover()
        self.assertEqual(len(available), 1)
        self.assertEqual(available[0]["id"], "vhost-manager.discover_configuration")
        self.assertEqual(available[0]["available_resources"], (resource_id,))
        output = broker.invoke(
            action.id, {"config_format": "caddyfile"}, resource_id=resource_id,
            idempotency_key="synthetic_request_0001")
        repeated_read = broker.invoke(
            action.id, {"config_format": "caddyfile"}, resource_id=resource_id,
            idempotency_key="synthetic_request_0001")

        self.assertEqual(output["virtual_hosts"][0]["hostnames"], ["app.test"])
        self.assertEqual(repeated_read, output)
        # Core validates the key but does not deduplicate invocations; reads
        # remain safe to repeat and no write/idempotency claim is implied.
        self.assertEqual(provider.read_snapshot.call_count, 2)
        self.assertEqual(resources.get.call_args.kwargs["permission"], PERMISSION)
        self.assertTrue(all(request.permission == PERMISSION
                            and request.resource_id == resource_id
                            and request.resource_type == "server"
                            for request in auth.requests))
        self.assertEqual([event for event, _fields in audit.events],
                         ["assistant_action_started", "assistant_action_executed"] * 2)
        self.assertTrue(all("resource_id" not in fields for _event, fields in audit.events))

        broker.resource_check = lambda _kind, _ident, _client: False
        self.assertEqual(broker.discover(), ())
        with self.assertRaises(ActionDenied):
            broker.invoke(
                action.id, {"config_format": "caddyfile"}, resource_id=resource_id,
                idempotency_key="synthetic_request_0002")
        self.assertEqual(provider.read_snapshot.call_count, 2)

    def test_action_response_bounds_large_observation_lists(self):
        names = [SimpleNamespace(value=f"host-{index}.example") for index in range(101)]
        observed_host = SimpleNamespace(
            server_type="nginx", names=names, endpoints=(), upstreams=(),
            conditional=False, tls_configured=None)
        result = SimpleNamespace(
            server_ref="opaque-resource", config_format="nginx", fingerprint="a" * 64,
            web_servers=(), virtual_hosts=(observed_host,), runtimes=(), relations=(),
            diagnostics=())
        output = _action_result(result)
        self.assertEqual(len(output["virtual_hosts"][0]["hostnames"]), 100)
        self.assertTrue(output["virtual_hosts"][0]["truncated"]["hostnames"])


if __name__ == "__main__":
    unittest.main()
