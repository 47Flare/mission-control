from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sftp_manager.assistant_actions import (
    AssistantActionUnavailable, action_declarations, hosting_inventory,
    register_actions,
)
from sftp_manager.contracts import SftpAccess, SftpHosting
from sftp_manager.plugin import SftpManagerPlugin
from sftp_manager.service import SftpManagerUnavailable
from sftp_manager.registry_hosting import RegistryHostingResolver
from core.contracts import Identity


ROOT = Path(__file__).parents[1]


def _hosting():
    return SftpHosting(
        hosting_id="res_host_a", client_id="account-a", name="Site A",
        primary_domain=None, server_id="agent-a", server_name="Agent A",
        endpoint="192.0.2.10", port=2223,
        host_key_fingerprint="SHA256:" + "A" * 43, state="ACTIVE",
        management_state="ready",
        capabilities=frozenset({"sftp", "public_key_auth", "restricted_account"}),
        administrative_ref="opaque-do-not-return", server_resource_id="res_server_a")


class _Repository:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def list_accesses(self, account_id, hosting_id, *, limit, principal_id):
        self.calls.append((account_id, hosting_id, limit, principal_id))
        return tuple(self.rows)


class _Resources:
    def __init__(self):
        self.calls = []
        self.rows = {
            "hosting": [SimpleNamespace(id="res_host_a", type="hosting",
                account_id="account-a", status="active", metadata={"name": "Site A"})],
            "server": [SimpleNamespace(id="res_server_a", type="server",
                account_id="account-a", status="active", metadata={"name": "Agent A"})],
            "virtual_machine": [], "container": [],
        }

    def discover(self, resource_type, *, permission, context=None):
        self.calls.append(("discover", resource_type, permission, context))
        return tuple(self.rows.get(resource_type, ()))

    def related(self, resource_id, relation_type, *, permission, context=None):
        self.calls.append(("related", resource_id, relation_type, permission, context))
        if resource_id == "res_server_a" and relation_type == "servers-manager.server.hosts_hosting":
            return (self.rows["hosting"][0],)
        return ()

    def get(self, resource_id, *, permission, context=None):
        self.calls.append(("get", resource_id, permission, context))
        return next((row for group in self.rows.values() for row in group
                     if row.id == resource_id and row.status == "active"
                     and row.account_id == context.access_account_id), None)


class _Plugin:
    def __init__(self, *, account="account-a", resource_type="hosting", status="active"):
        self._manager = SimpleNamespace(repository=_Repository([
            SftpAccess("local-a", "account-a", "res_host_a", "Personal",
                       "sftp_a", "ssh-ed25519 AAAA public-key-material", "SHA256:fp",
                       "active", "2026-01-01T00:00:00Z", principal_id="user-a",
                       registry_resource_id="res_access_a"),
            SftpAccess("local-other", "account-a", "res_host_a", "Other user",
                       "sftp_other", "ssh-ed25519 BBBB public-key-material", "SHA256:other",
                       "active", "2026-01-01T00:00:00Z", principal_id="user-b",
                       registry_resource_id="res_access_other"),
        ]))
        self._resources = _Resources()
        self._resources.rows["hosting"][0].type = resource_type
        self._resources.rows["hosting"][0].status = status
        self._resolver = RegistryHostingResolver(self._resources,
            SimpleNamespace(resolve=lambda hosting_id, server_id, account_id: {
                "management_state": "ready", "server_resource_id": server_id,
                "server_id": "agent-a", "endpoint": "192.0.2.10", "port": 2223,
                "host_key_fingerprint": "SHA256:" + "A" * 43,
                "administrative_ref": "opaque-do-not-return",
                "capabilities": ["sftp", "public_key_auth", "restricted_account"],
            } if (hosting_id, server_id, account_id) ==
                ("res_host_a", "res_server_a", "account-a") else None),
            lambda: None)
        self.authorized_identities = []
        self.hosting = _hosting()
        self.resource = SimpleNamespace(id="res_host_a", type=resource_type,
                                        account_id=account, status=status)

    def _resolve(self, account_id, hosting_id, *, context, permission):
        assert context.access_account_id == account_id
        return self._resolver.resolve(account_id, hosting_id, permission=permission,
                                      context=context)

    def _registry_get(self, resource_id, permission, *, context):
        assert permission == "sftp-manager:view"
        return self._resources.get(resource_id, permission=permission, context=context)

    def _valid_hosting(self, hosting, account_id):
        return isinstance(hosting, SftpHosting) and hosting.client_id == account_id

    def _core_authorizes(self, identity, hosting, permission, *, context):
        assert context.access_account_id == hosting.client_id
        self.authorized_identities.append(identity)
        return identity.subject_id == "user-a" and permission == "sftp-manager:view"


def _invoke(plugin, *, account="account-a", resource_id="res_host_a", actor="user-a"):
    client = SimpleNamespace(access_account_id=account)
    principal_identity = Identity(actor, None, "client")
    checked = []

    def require_current():
        checked.append((account, actor, resource_id))
        return account == "account-a" and actor == "user-a" and resource_id == "res_host_a"

    context = SimpleNamespace(plugin_id="sftp-manager",
        action_id="sftp-manager.hosting.inventory", capability="sftp-manager:view",
        service_key="sftp-manager.access", client=client,
        resource_type="hosting", resource_id=resource_id,
        resource_refs=(("hosting", resource_id), ("account", account)),
        require_current=require_current)
    plugin._context = SimpleNamespace(services=SimpleNamespace())
    result = hosting_inventory(plugin, parameters={},
        principal=SimpleNamespace(identity=principal_identity), client=client,
        resource_id=resource_id, idempotency_key="unused-read-key",
        assistant_action_context=context)
    return result, context, checked


def test_manifest_declares_handler_backed_actions_with_host_gated_mutations():
    manifest = json.loads((ROOT / "sftp_manager" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["assistant_actions"] == action_declarations()
    actions = {action["id"]: action for action in action_declarations()}
    assert set(actions) == {"hosting.inventory", "hosting.create",
                            "access.replace_key", "access.revoke"}
    action = actions["hosting.inventory"]
    assert action["scope"] == "resource" and action["resource_type"] == "hosting"
    assert action["capability"] == "sftp-manager:view"
    assert action["effect"] == "read" and action["confirmation_required"] is False
    for action_id, capability, resource_type, operation, scope in (
            ("hosting.create", "sftp-manager:create", "hosting", "create", "mcp:write"),
            ("access.replace_key", "sftp-manager:replace-key", "sftp_access", "update", "mcp:write"),
            ("access.revoke", "sftp-manager:revoke", "sftp_access", "delete", "mcp:delete")):
        candidate = actions[action_id]
        assert candidate["capability"] == capability
        assert candidate["resource_type"] == resource_type
        assert candidate["operation"] == operation and candidate["oauth_scope"] == scope
        assert candidate["effect"] == "write" and candidate["confirmation_required"] is True
        assert "private_key" not in repr(candidate["parameters"])
        assert "secret" not in repr(candidate["parameters"]).lower()
    assert actions["hosting.create"]["parameters"]["properties"]["public_key"]["writeOnly"] is True
    assert actions["access.replace_key"]["parameters"]["properties"]["public_key"]["writeOnly"] is True
    assert actions["access.revoke"]["parameters"]["required"] == ["confirm"]


def test_inventory_is_account_hosting_and_principal_scoped_and_secret_safe():
    plugin = _Plugin()
    result, context, checked = _invoke(plugin)
    assert result["hosting_id"] == "res_host_a"
    assert result["endpoint"] == "192.0.2.10" and result["port"] == 2223
    assert [item["registry_resource_id"] for item in result["accesses"]] == ["res_access_a"]
    assert "public_key" not in repr(result)
    assert "opaque-do-not-return" not in repr(result)
    assert "server_id" not in result and "administrative_ref" not in result
    assert plugin._manager.repository.calls == [("account-a", "res_host_a", 100, "user-a")]
    assert checked == [("account-a", "user-a", "res_host_a")] * 2
    assert plugin._resources.calls
    assert all(call[-1].access_account_id == "account-a"
               for call in plugin._resources.calls)
    assert any(call[0] == "related" for call in plugin._resources.calls)


@pytest.mark.parametrize("kwargs", [
    {"account": "account-b"},
    {"resource_id": "res_host_b"},
    {"actor": "user-b"},
])
def test_inventory_denies_cross_account_resource_or_identity(kwargs):
    with pytest.raises(AssistantActionUnavailable):
        _invoke(_Plugin(), **kwargs)


def test_inventory_rejects_non_hosting_and_unavailable_registry_resources():
    plugin = _Plugin(resource_type="sftp_access")
    with pytest.raises(AssistantActionUnavailable):
        _invoke(plugin)


def test_inventory_rejects_unknown_parameters():
    plugin = _Plugin()
    with pytest.raises(AssistantActionUnavailable):
        hosting_inventory(plugin, parameters={"account_id": "account-b"},
            principal=SimpleNamespace(identity=SimpleNamespace(subject_id="user-a")),
            client=SimpleNamespace(access_account_id="account-a"),
            resource_id="res_host_a", idempotency_key="read-key")
    plugin = _Plugin(status="revoked")
    with pytest.raises(AssistantActionUnavailable):
        _invoke(plugin)


def test_registration_stages_existing_mutations_behind_core_host_approval():
    plugin = _Plugin()
    registered = {}
    receipt_resolvers = {}

    def register(action_id, handler, *, receipt_resolver=None):
        registered.setdefault(action_id, handler)
        if receipt_resolver is not None:
            receipt_resolvers[action_id] = receipt_resolver

    register_actions(plugin, register)
    assert tuple(registered) == ("hosting.inventory", "hosting.create",
                                 "access.replace_key", "access.revoke")
    assert all(callable(handler) for handler in registered.values())
    assert set(receipt_resolvers) == {
        "hosting.create", "access.replace_key", "access.revoke"}
    import inspect
    expected = {"assistant_action_context", "parameters", "principal", "client",
                "resource_id", "idempotency_key"}
    for handler in registered.values():
        signature = inspect.signature(handler)
        assert expected.issubset(signature.parameters)
        assert all(parameter.kind is not inspect.Parameter.VAR_KEYWORD
                   for parameter in signature.parameters.values())


def test_synthetic_oauth_entitlement_call_uses_exact_service_permission_and_context():
    calls = []

    class Entitlements:
        def limits_for_service(self, service_key, *, permission, context=None):
            calls.append((service_key, permission, context))
            if context is None:
                raise AssertionError("OAuth entitlement reads must pass Core context")
            return {"max_accesses": {"value": 1, "unit": "count"}}

    plugin = SftpManagerPlugin()
    client = SimpleNamespace(access_account_id="account-a")
    plugin._context = SimpleNamespace(services=SimpleNamespace(plugin_ports={
        "core.service_entitlements": Entitlements()}))
    assert plugin._access_limit(_hosting(), Identity("user-a", None, "client"),
        "sftp-manager:create", context=client) == 1
    assert calls == [("sftp-manager.access", "sftp-manager:create", client)]

    with pytest.raises(SftpManagerUnavailable):
        plugin._access_limit(_hosting(), Identity("user-a", None, "client"),
            "sftp-manager:create", context=SimpleNamespace(access_account_id="account-b"))
    assert len(calls) == 1
