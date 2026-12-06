"""Synthetic PluginManager/broker vertical against a Core v1 checkout.

Run with the Core repository checked out at the desired commit:
    python vhost_manager_tests/run_assistant_action_v1_vertical.py --core-root PATH
Core runtime dependencies (Flask/Werkzeug) must be installed in this interpreter.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--core-root", required=True, type=Path,
                        help="Core checkout root containing core/ (AssistantActionContext v1)")
    args = parser.parse_args()
    core_root = args.core_root.resolve(strict=True)
    if not (core_root / "core" / "contracts.py").is_file():
        parser.error("--core-root must contain core/contracts.py")
    sys.path[:0] = [str(core_root), str(ROOT)]

    from core.app import create_core_app
    from core.assistant_actions import ActionDenied, AssistantActionBroker
    from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                                ClientContext, CoreServices, Identity)
    from core.plugin_registry import manifest_from_mapping
    from core.plugins import PluginSource
    from vhost_manager import ConfigSnapshot, SnapshotFile, create_plugin
    from vhost_manager.plugin import ACTION_ID, PERMISSION, SNAPSHOT_PORT

    class HostAuthorization:
        allowed = True

        def authorize(self, request):
            return AuthorizationDecision(self.allowed and request.permission == PERMISSION)

    class Audit:
        def __init__(self):
            self.events = []

        def emit(self, event, fields):
            self.events.append((event, dict(fields)))

        def emit_plugin_event(self, **fields):
            self.events.append((fields["event"], dict(fields)))

    class Registry:
        def synchronize_lifecycle(self, _states):
            return None

        def for_plugin(self, _plugin_id, _manifest, **scopes):
            class View:
                def get(self, resource_id, *, permission, context=None):
                    identity = scopes["identity"].current_identity()
                    client = scopes["client_context"]()
                    if identity is None or client is None or client != context:
                        return None
                    decision = scopes["authorization"].authorize(AuthorizationRequest(
                        identity=identity, permission=permission, client=client,
                        resource_id=resource_id, resource_type="server"))
                    if (decision.allowed and resource_id == "synthetic-server-a"):
                        return SimpleNamespace(type="server", status="active")
                    return None
            return View()

    class SnapshotProvider:
        def __init__(self):
            self.calls = 0
            self.after_snapshot = None

        def read_snapshot(self, resource_id, config_format):
            self.calls += 1
            snapshot = ConfigSnapshot(
                "synthetic-snapshot", resource_id, "fixture-provider", config_format,
                "2026-12-06T10:00:00Z", (SnapshotFile(
                    "/etc/nginx/site.conf",
                    "http { server { server_name example.test; "
                    "proxy_pass http://fixture-upstream:8080/path?token=synthetic-secret; } }"),))
            if self.after_snapshot:
                self.after_snapshot()
            return snapshot

    class HandlerLease:
        active = True

    @contextmanager
    def handler_context_scope(_action, _principal, _client):
        lease = HandlerLease()
        try:
            yield lease
        finally:
            lease.active = False

    manifest_path = ROOT / "vhost_manager" / "manifest.json"
    manifest = manifest_from_mapping(json.loads(
        manifest_path.read_text(encoding="utf-8")))
    identity = Identity("synthetic-actor", "synthetic-account-a", "client")
    client = ClientContext("synthetic-account-a", "synthetic-account-a")
    authorization, audit, provider = HostAuthorization(), Audit(), SnapshotProvider()
    services = CoreServices(
        identity=SimpleNamespace(current_identity=lambda: identity),
        authorization=authorization, audit=audit,
        client_context=lambda: client, resource_registry=Registry(),
        plugin_ports={SNAPSHOT_PORT: provider})
    source = PluginSource(
        manifest, create_plugin, approved_assistant_actions=(ACTION_ID,),
        port_keys=(SNAPSHOT_PORT,), resource_read_types=("server",))

    def compose(selected_source, selected_services=services):
        return create_core_app(
            secret_key="synthetic-core-v1-integration-secret",
            services=selected_services, sources=(selected_source,),
            enabled_plugins={"vhost-manager"}, trusted_plugins={"vhost-manager"})

    manager = compose(source).extensions["47flare.plugin_manager"]
    action_id = "vhost-manager." + ACTION_ID
    assert action_id in manager.assistant_action_handlers
    broker = AssistantActionBroker.from_manager(
        manager, identity=lambda: identity, client_context=lambda: client,
        authorization=authorization, audit=audit,
        availability_check=lambda *_args: True,
        resource_check=lambda *_args: True,
        audit_reference=lambda value: "synthetic-" + value,
        handler_context_scope=handler_context_scope)

    output = broker.invoke(
        action_id, {"config_format": "nginx"},
        resource_id="synthetic-server-a",
        idempotency_key="synthetic_core_v1_read_0001")
    assert output["virtual_hosts"][0]["hostnames"] == ["example.test"]
    assert "synthetic-secret" not in repr(output)
    plugin_events = [event for event in audit.events
                     if event[0].startswith("vhost-manager.assistant_action_resource_read_")]
    assert len(plugin_events) == 2
    for _name, fields in plugin_events:
        metadata = json.loads(fields["metadata_json"])
        assert metadata["resource_type"] == "server"
        assert re.fullmatch(r"[a-f0-9]{64}", metadata["resource_hash"])
        assert "synthetic-server-a" not in repr(fields)

    authorization.allowed = False
    try:
        broker.invoke(action_id, {"config_format": "nginx"},
                      resource_id="synthetic-server-a",
                      idempotency_key="synthetic_core_v1_deny_00001")
    except ActionDenied:
        pass
    else:
        raise AssertionError("preflight denial was not enforced")
    assert provider.calls == 1

    authorization.allowed = True
    provider.after_snapshot = lambda: setattr(authorization, "allowed", False)
    try:
        broker.invoke(action_id, {"config_format": "nginx"},
                      resource_id="synthetic-server-a",
                      idempotency_key="synthetic_core_v1_revoke_0001")
    except RuntimeError as exc:
        assert str(exc) == "assistant_action_authorization_revoked"
    else:
        raise AssertionError("in-flight revocation was not enforced")
    assert provider.calls == 2

    class BrokenAudit:
        def emit(self, _event, _fields):
            return None

        def emit_plugin_event(self, **_fields):
            raise RuntimeError("synthetic audit unavailable")

    failing_services = CoreServices(
        identity=services.identity, authorization=authorization,
        audit=BrokenAudit(), client_context=services.client_context,
        resource_registry=Registry(), plugin_ports={SNAPSHOT_PORT: provider})
    failing_source = PluginSource(
        manifest, create_plugin, approved_assistant_actions=(ACTION_ID,),
        port_keys=(SNAPSHOT_PORT,), resource_read_types=("server",))
    failing_manager = compose(failing_source, failing_services).extensions[
        "47flare.plugin_manager"]
    failing_broker = AssistantActionBroker.from_manager(
        failing_manager, identity=lambda: identity, client_context=lambda: client,
        authorization=authorization, audit=audit,
        availability_check=lambda *_args: True,
        resource_check=lambda *_args: True,
        audit_reference=lambda value: "synthetic-" + value,
        handler_context_scope=handler_context_scope)
    authorization.allowed = True
    provider.after_snapshot = None
    reads_before = provider.calls
    try:
        failing_broker.invoke(action_id, {"config_format": "nginx"},
                              resource_id="synthetic-server-a",
                              idempotency_key="synthetic_core_v1_audit_0001")
    except Exception:
        pass
    else:
        raise AssertionError("audit outage was not fail-closed")
    assert provider.calls == reads_before

    unapproved = PluginSource(
        manifest, create_plugin, port_keys=(SNAPSHOT_PORT,),
        resource_read_types=("server",))
    unapproved_manager = compose(unapproved).extensions["47flare.plugin_manager"]
    assert not unapproved_manager.assistant_action_handlers
    print("PASS: PluginManager/broker v1 read, audit digest, denial, revoke, "
          "audit fail-closed and unapproved action hidden")


if __name__ == "__main__":
    main()
