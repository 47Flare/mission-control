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
from core.contracts import AuthorizationDecision, AuthorizationRequest, ClientContext, Identity


class SyntheticActionContext:
    def __init__(self, resource_id, *, active=True, account_id="account-a",
                 include_server=True):
        self.plugin_id = "vhost-manager"
        self.action_id = "vhost-manager.discover_configuration"
        self.service_key = None
        self.service_id = None
        self.capability = PERMISSION
        self.identity = Identity("synthetic-actor", account_id, "client")
        self.client = ClientContext(account_id, account_id)
        self.resource_refs = (("server", resource_id), ("account", account_id)) \
            if include_server else (("account", account_id),)
        self.permissions = frozenset({PERMISSION})
        self.active = active
        self.requests = []

    def authorize(self, request):
        self.requests.append(request)
        return AuthorizationDecision(
            self.active and isinstance(request, AuthorizationRequest)
            and request.permission == PERMISSION
            and (request.resource_id is None
                 or (request.resource_type, request.resource_id) in self.resource_refs)
            and request.client == self.client)

    def require_current(self):
        return self.active


class SyntheticAssistantActionContextV1:
    def __init__(self, resource_id, *, active=True, account_id="account-a"):
        self.plugin_id = "vhost-manager"
        self.action_id = "vhost-manager.discover_configuration"
        self.action_version = "1.0.0"
        self.capability = PERMISSION
        self.scope = "resource"
        self.client = ClientContext(account_id, account_id)
        self.service_key = None
        self.resource_type = "server"
        self.resource_id = resource_id
        # Core AssistantActionContext v1 binds the account in `client` and
        # exposes only action parameter/target resource references here.
        self.resource_refs = (("server", resource_id),)
        self.active = active
        self.checks = 0

    def require_current(self):
        self.checks += 1
        return self.active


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

    def test_unapproved_action_is_not_registered_by_host_context(self):
        registration = Mock()
        registration.services = SimpleNamespace(plugin_ports={}, assistant_action_context=None)
        registration.resources = None
        registration.register_assistant_action.return_value = False
        self.assertFalse(create_plugin().register(registration))
        registration.register_assistant_action.assert_called_once()

    def test_missing_host_minted_context_fails_before_resource_or_snapshot_access(self):
        resource_id = "res_synthetic_123"
        resources, provider = Mock(), Mock()
        registration = Mock()
        registration.services = SimpleNamespace(
            plugin_ports={SNAPSHOT_PORT: provider}, assistant_action_context=None)
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        create_plugin().register(registration)
        handler = registration.register_assistant_action.call_args.args[1]
        with self.assertRaisesRegex(RuntimeError, "assistant_action_context_unavailable"):
            handler(parameters={"config_format": "nginx"}, principal=None,
                    resource_id=resource_id, idempotency_key="synthetic_request_0001")
        resources.get.assert_not_called()
        provider.read_snapshot.assert_not_called()

    def test_missing_resource_audit_sink_fails_before_snapshot_provider(self):
        resource_id = "res_synthetic_123"
        scoped_context = SyntheticActionContext(resource_id)
        provider, resources = Mock(), Mock()
        resources.get.return_value = SimpleNamespace(type="server", status="active")
        registration = Mock()
        registration.services = SimpleNamespace(
            plugin_ports={SNAPSHOT_PORT: provider},
            assistant_action_context=scoped_context)
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        create_plugin().register(registration)
        handler = registration.register_assistant_action.call_args.args[1]

        with self.assertRaisesRegex(
                RuntimeError, "assistant_action_resource_audit_unavailable"):
            handler(parameters={"config_format": "nginx"}, principal=None,
                    resource_id=resource_id, idempotency_key="synthetic_request_0001",
                    client=scoped_context.client)
        provider.read_snapshot.assert_not_called()

    def test_action_uses_opaque_server_resource_and_returns_sanitized_observations(self):
        resource_id = "res_synthetic_123"

        class Resources:
            def __init__(self):
                self.calls = []

            def get(self, ident, *, permission, context=None):
                self.calls.append((ident, permission))
                return (SimpleNamespace(type="server", status="active")
                        if ident == resource_id else None)

        class Provider:
            def __init__(self):
                self.calls = []

            def read_snapshot(self, server_ref, config_format):
                self.calls.append((server_ref, config_format))
                return ConfigSnapshot(
                    "synthetic-snapshot", server_ref, "fixture-provider", config_format,
                    "2026-12-01T10:00:00Z", (SnapshotFile(
                        "/etc/nginx/site.conf",
                        "http { server { listen 8080; server_name example.test; root /srv/www/example; proxy_pass http://internal.example:8080/path?token=fixture-secret; } }\n"),))

        resources, provider = Resources(), Provider()
        scoped_context = SyntheticActionContext(resource_id)
        registration = Mock()
        registration.services = SimpleNamespace(
            plugin_ports={SNAPSHOT_PORT: provider},
            assistant_action_context=scoped_context, audit=Mock())
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        self.assertTrue(create_plugin().register(registration))
        handler = registration.register_assistant_action.call_args.args[1]
        output = handler(parameters={"config_format": "nginx"}, principal=None,
                         resource_id=resource_id, idempotency_key="synthetic_request_0001",
                         client=scoped_context.client)

        self.assertEqual(resources.calls, [(resource_id, PERMISSION)])
        self.assertEqual(provider.calls, [(resource_id, "nginx")])
        self.assertEqual(len(scoped_context.requests), 2)
        self.assertEqual(output["virtual_hosts"][0]["hostnames"], ["example.test"])
        self.assertEqual(output["virtual_hosts"][0]["listeners"], ["8080"])
        self.assertEqual(output["virtual_hosts"][0]["upstreams"], ["internal.example"])
        self.assertNotIn("/etc/nginx/site.conf", repr(output))
        self.assertNotIn("/srv/www/example", repr(output))
        self.assertNotIn("fixture-secret", repr(output))
        self.assertNotIn("/path", repr(output))
        audit_events = registration.services.audit.emit.call_args_list
        self.assertEqual([call.args[0] for call in audit_events], [
            "assistant_action_resource_read_started",
            "assistant_action_resource_read_completed",
        ])
        audit_fields = [call.args[1] for call in audit_events]
        self.assertTrue(all(fields["metadata"]["resource_type"] == "server"
                            and len(fields["metadata"]["resource_hash"]) == 64
                            and fields["metadata"]["operation"] == "discover_configuration"
                            for fields in audit_fields))
        self.assertTrue(all(resource_id not in repr(fields) for fields in audit_fields))

    def test_v1_assistant_action_context_is_injected_and_lease_revalidated(self):
        resource_id = "res_synthetic_123"
        action_context = SyntheticAssistantActionContextV1(resource_id)

        class Resources:
            def get(self, ident, *, permission, context=None):
                self.request = (ident, permission, context)
                return SimpleNamespace(type="server", status="active")

        class Provider:
            def read_snapshot(self, server_ref, config_format):
                return ConfigSnapshot(
                    "synthetic-snapshot", server_ref, "fixture-provider", config_format,
                    "2026-12-06T10:00:00Z", (SnapshotFile(
                        "/etc/nginx/site.conf",
                        "http { server { server_name v1.example.test; } }\n"),))

        provider, resources, audit = Provider(), Resources(), Mock()
        registration = Mock()
        registration.services = SimpleNamespace(
            plugin_ports={SNAPSHOT_PORT: provider}, audit=audit)
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        create_plugin().register(registration)
        handler = registration.register_assistant_action.call_args.args[1]

        output = handler(
            parameters={"config_format": "nginx"}, principal=None,
            resource_id=resource_id, idempotency_key="synthetic_v1_request_0001",
            client=action_context.client,
            assistant_action_context=action_context)
        self.assertEqual(resources.request, (resource_id, PERMISSION, action_context.client))
        self.assertEqual(output["virtual_hosts"][0]["hostnames"], ["v1.example.test"])
        self.assertEqual(action_context.checks, 2)
        self.assertEqual(audit.emit.call_count, 2)

    def test_v1_assistant_action_context_denies_and_discards_on_lease_revocation(self):
        resource_id = "res_synthetic_123"

        class Resources:
            def get(self, ident, *, permission, context=None):
                return SimpleNamespace(type="server", status="active")

        class Provider:
            def __init__(self, action_context):
                self.action_context = action_context
                self.calls = 0

            def read_snapshot(self, server_ref, config_format):
                self.calls += 1
                self.action_context.active = False
                return ConfigSnapshot(
                    "synthetic-snapshot", server_ref, "fixture-provider", config_format,
                    "2026-12-06T10:00:00Z", (SnapshotFile(
                        "/etc/nginx/site.conf",
                        "http { server { server_name revoked.example.test; } }\n"),))

        for initially_active in (False, True):
            action_context = SyntheticAssistantActionContextV1(
                resource_id, active=initially_active)
            provider, resources = Provider(action_context), Mock()
            resources.get.return_value = SimpleNamespace(type="server", status="active")
            registration = Mock()
            registration.services = SimpleNamespace(
                plugin_ports={SNAPSHOT_PORT: provider}, audit=Mock())
            registration.resources = resources
            registration.register_assistant_action.return_value = True
            create_plugin().register(registration)
            handler = registration.register_assistant_action.call_args.args[1]

            expected = ("assistant_action_context_unavailable" if not initially_active
                        else "assistant_action_authorization_revoked")
            with self.assertRaisesRegex(RuntimeError, expected):
                handler(parameters={"config_format": "nginx"}, principal=None,
                        resource_id=resource_id,
                        idempotency_key="synthetic_v1_request_0002",
                        client=action_context.client,
                        assistant_action_context=action_context)
            self.assertEqual(provider.calls, 0 if not initially_active else 1)
            if not initially_active:
                resources.get.assert_not_called()

    def test_action_fails_closed_before_snapshot_read_for_wrong_resource_or_missing_port(self):
        resource_id = "res_synthetic_123"

        class Resources:
            def __init__(self, resource_type):
                self.resource_type = resource_type

            def get(self, _ident, *, permission, context=None):
                self.asserted_permission = permission
                return SimpleNamespace(type=self.resource_type, status="active")

        provider = Mock()
        for resource_type, candidate_provider, error in (
                ("hosting", provider, "server_resource_unavailable"),
                ("server", None, "snapshot_provider_unavailable")):
            scoped_context = SyntheticActionContext(resource_id)
            registration = Mock()
            registration.services = SimpleNamespace(
                plugin_ports=({SNAPSHOT_PORT: candidate_provider}
                              if candidate_provider is not None else {}),
                assistant_action_context=scoped_context)
            registration.resources = Resources(resource_type)
            create_plugin().register(registration)
            handler = registration.register_assistant_action.call_args.args[1]
            with self.assertRaisesRegex(RuntimeError, error):
                handler(parameters={"config_format": "nginx"}, principal=None,
                         resource_id=resource_id, idempotency_key="synthetic_request_0001",
                         client=scoped_context.client)
        provider.read_snapshot.assert_not_called()

    def test_action_context_revocation_during_snapshot_read_discards_result(self):
        resource_id = "res_synthetic_123"
        scoped_context = SyntheticActionContext(resource_id)
        resources = Mock()
        resources.get.return_value = SimpleNamespace(type="server", status="active")

        class RevokingProvider:
            def __init__(self):
                self.calls = 0

            def read_snapshot(self, server_ref, config_format):
                self.calls += 1
                scoped_context.active = False
                return ConfigSnapshot(
                    "synthetic-snapshot", server_ref, "fixture-provider", config_format,
                    "2026-12-01T10:00:00Z", (SnapshotFile(
                        "/etc/caddy/Caddyfile", "app.test { root * /srv/private }\n"),))

        provider = RevokingProvider()
        registration = Mock()
        registration.services = SimpleNamespace(
            plugin_ports={SNAPSHOT_PORT: provider},
            assistant_action_context=scoped_context, audit=Mock())
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        create_plugin().register(registration)
        handler = registration.register_assistant_action.call_args.args[1]

        with self.assertRaisesRegex(RuntimeError, "assistant_action_authorization_revoked"):
            handler(parameters={"config_format": "caddyfile"}, principal=None,
                    resource_id=resource_id, idempotency_key="synthetic_request_0001",
                    client=scoped_context.client)
        self.assertEqual(provider.calls, 1)
        # The context lease itself refuses the second check after revocation,
        # so the scoped authorization callback is no longer consulted.
        self.assertEqual(len(scoped_context.requests), 1)

    def test_action_context_without_the_target_resource_is_denied_before_provider(self):
        resource_id = "res_synthetic_123"
        scoped_context = SyntheticActionContext(resource_id, include_server=False)
        provider = Mock()
        resources = Mock()
        registration = Mock()
        registration.services = SimpleNamespace(
            plugin_ports={SNAPSHOT_PORT: provider},
            assistant_action_context=scoped_context, audit=Mock())
        registration.resources = resources
        registration.register_assistant_action.return_value = True
        create_plugin().register(registration)
        handler = registration.register_assistant_action.call_args.args[1]

        with self.assertRaisesRegex(RuntimeError, "assistant_action_context_unavailable"):
            handler(parameters={"config_format": "nginx"}, principal=None,
                    resource_id=resource_id, idempotency_key="synthetic_request_0001",
                    client=scoped_context.client)
        resources.get.assert_not_called()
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
        resources.get.return_value = SimpleNamespace(type="server", status="active")
        provider = Mock()
        provider.read_snapshot.return_value = ConfigSnapshot(
            "synthetic-snapshot", resource_id, "fixture-provider", "caddyfile",
            "2026-12-01T10:00:00Z", (SnapshotFile(
                "/etc/caddy/Caddyfile", "app.test { reverse_proxy 127.0.0.1:8080 }\n"),))
        scoped_context = SyntheticActionContext(resource_id)
        registration = Mock()
        registration.services = SimpleNamespace(
            plugin_ports={SNAPSHOT_PORT: provider},
            assistant_action_context=scoped_context, audit=Mock())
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
        self.assertEqual(len(scoped_context.requests), 4)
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
