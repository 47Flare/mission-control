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
        self._resources = object()
        self.hosting = _hosting()
        self.resource = SimpleNamespace(id="res_host_a", type=resource_type,
                                        account_id=account, status=status)

    def _resolve(self, account_id, hosting_id, *, context, permission):
        assert context.access_account_id == account_id
        assert permission == "sftp-manager:view"
        return self.hosting if account_id == "account-a" and hosting_id == "res_host_a" else None

    def _registry_get(self, resource_id, permission, *, context):
        assert permission == "sftp-manager:view"
        return (self.resource if context.access_account_id == "account-a"
                and resource_id == "res_host_a" else None)

    def _valid_hosting(self, hosting, account_id):
        return hosting is self.hosting and hosting.client_id == account_id

    def _core_authorizes(self, identity, hosting, permission, *, context):
        assert context.access_account_id == hosting.client_id
        return identity.subject_id == "user-a" and permission == "sftp-manager:view"


def _invoke(plugin, *, account="account-a", resource_id="res_host_a", actor="user-a"):
    return hosting_inventory(plugin, parameters={},
        principal=SimpleNamespace(identity=SimpleNamespace(subject_id=actor)),
        client=SimpleNamespace(access_account_id=account), resource_id=resource_id,
        idempotency_key="unused-read-key")


def test_manifest_declares_only_supported_inventory_action():
    manifest = json.loads((ROOT / "sftp_manager" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["assistant_actions"] == action_declarations()
    assert [action["id"] for action in action_declarations()] == ["hosting.inventory"]
    action = action_declarations()[0]
    assert action["scope"] == "resource" and action["resource_type"] == "hosting"
    assert action["capability"] == "sftp-manager:view"
    assert action["effect"] == "read" and action["confirmation_required"] is False
    assert "create" not in action["id"] and "revoke" not in action["id"]


def test_inventory_is_account_hosting_and_principal_scoped_and_secret_safe():
    plugin = _Plugin()
    result = _invoke(plugin)
    assert result["hosting_id"] == "res_host_a"
    assert result["endpoint"] == "192.0.2.10" and result["port"] == 2223
    assert [item["registry_resource_id"] for item in result["accesses"]] == ["res_access_a"]
    assert "public_key" not in repr(result)
    assert "opaque-do-not-return" not in repr(result)
    assert "server_id" not in result and "administrative_ref" not in result
    assert plugin._manager.repository.calls == [("account-a", "res_host_a", 100, "user-a")]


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


def test_registration_exposes_no_unsupported_mutations():
    plugin = _Plugin()
    registered = {}
    register_actions(plugin, lambda action_id, handler: registered.setdefault(action_id, handler))
    assert tuple(registered) == ("hosting.inventory",)
