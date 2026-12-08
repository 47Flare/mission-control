from __future__ import annotations

import base64
import struct
from datetime import datetime, timezone
from types import SimpleNamespace
import uuid

import pytest

from core.contracts import AuthorizationDecision, Identity
from sftp_manager.assistant_actions import (
    AssistantActionUnavailable, create_access_action, replace_access_key_action,
    revoke_access_action,
)
from sftp_manager.contracts import AgentResult, SftpHosting
from sftp_manager.repository import SQLiteAccessRepository
from sftp_manager.service import (
    SftpHostingUnavailable, SftpManager, SftpOperationUncertain,
)


def _key(byte):
    algorithm = b"ssh-ed25519"
    blob = (struct.pack(">I", len(algorithm)) + algorithm
            + struct.pack(">I", 32) + bytes([byte]) * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + " test"


HOSTING_A = SftpHosting(
    hosting_id="res_host_a", client_id="account-a", name="Synthetic A",
    primary_domain=None, server_id="agent-a", server_name="Synthetic agent",
    endpoint="192.0.2.10", port=2223,
    host_key_fingerprint="SHA256:" + "A" * 43, state="ACTIVE",
    management_state="ready",
    capabilities=frozenset({"sftp", "public_key_auth", "restricted_account"}),
    administrative_ref="opaque-ref-a", server_resource_id="res_server_a")


class _Clock:
    @staticmethod
    def now():
        return datetime(2026, 12, 1, tzinfo=timezone.utc)


class _Agent:
    def __init__(self):
        self.calls = []
        self.results = {}
        self.operation_queries = []
        self.timeout_after_create_once = False

    def capabilities(self, _server_id):
        return {"public_key_auth_only": True, "restricted_sftp": True,
            "internal_sftp": True, "chroot": True, "force_command": True,
            "shell": False, "password_auth": False, "port_forwarding": False,
            "operations": ["create_access", "revoke_access", "replace_key"]}

    def create_access(self, server_id, _admin_ref, access_id, operation_id, public_key):
        self.calls.append(("create", server_id, access_id, operation_id, public_key))
        result = self.results.setdefault(operation_id,
            AgentResult(operation_id, "applied", username="sftp_synthetic_a"))
        if self.timeout_after_create_once:
            self.timeout_after_create_once = False
            raise TimeoutError("synthetic response lost after agent apply")
        return result

    def get_operation(self, server_id, operation_id, action, access_id):
        self.operation_queries.append((server_id, operation_id, action, access_id))
        if action != "create" or not any(
                call[1] == server_id and call[2] == access_id and call[3] == operation_id
                for call in self.calls if call[0] == "create"):
            raise RuntimeError("operation binding mismatch")
        return self.results[operation_id]

    def replace_key(self, server_id, access_id, operation_id, public_key):
        self.calls.append(("replace", server_id, access_id, operation_id, public_key))
        return self.results.setdefault(operation_id, AgentResult(operation_id, "applied"))

    def revoke_access(self, server_id, access_id, operation_id):
        self.calls.append(("revoke", server_id, access_id, operation_id))
        return self.results.setdefault(operation_id, AgentResult(operation_id, "applied"))


class _Registry:
    def __init__(self):
        self.rows = {"res_host_a": SimpleNamespace(id="res_host_a", type="hosting",
            account_id="account-a", status="active", metadata={"name": "Synthetic A"},
            revision=1)}
        self.relations = {}

    def get(self, resource_id, *, permission, context=None):
        assert permission == "sftp-manager:view"
        row = self.rows.get(resource_id)
        if row is None or context is None or row.account_id != context.access_account_id:
            return None
        return row

    def register(self, account_id, _service_id, resource_type, external_ref, metadata):
        resource_id = "res_access_" + external_ref
        row = self.rows.setdefault(resource_id, SimpleNamespace(id=resource_id,
            type=resource_type, account_id=account_id, status="active",
            metadata=dict(metadata), revision=1))
        return row

    def relate(self, resource_id, _relation_type, hosting_id):
        self.relations[resource_id] = hosting_id
        return SimpleNamespace(id="rel_" + resource_id)

    def related(self, resource_id, relation_type, *, permission, context=None):
        assert relation_type == "sftp-manager.access.on_hosting"
        assert permission == "sftp-manager:view"
        hosting_id = self.relations.get(resource_id)
        return (self.rows[hosting_id],) if hosting_id in self.rows else ()

    def update(self, resource_id, *, expected_revision, metadata=None, **_kwargs):
        row = self.rows[resource_id]
        assert row.revision == expected_revision
        row.revision += 1
        row.metadata = dict(metadata or row.metadata)
        return row

    def unrelate(self, relation_id):
        resource_id = relation_id.removeprefix("rel_")
        self.relations.pop(resource_id, None)

    def invalidate(self, resource_id, *, expected_revision):
        row = self.rows[resource_id]
        assert row.revision == expected_revision
        row.status = "revoked"
        row.revision += 1


class _Plugin:
    def __init__(self, repository, agent, registry):
        self._resources = registry
        self._agent = agent
        self._manager = SftpManager(repository, agent, _Clock(), resources=registry,
            service_id_resolver=lambda _account, _permission: "service-sftp-a")
        self._hosting = HOSTING_A
        self._context = None

    def _resolve(self, account_id, hosting_id, *, context, permission):
        assert context.access_account_id == account_id
        if (account_id, hosting_id) == ("account-a", "res_host_a"):
            return self._hosting
        return None

    def _registry_get(self, resource_id, _permission, *, context):
        return self._resources.get(resource_id, permission="sftp-manager:view", context=context)

    @staticmethod
    def _valid_hosting(hosting, account_id):
        return isinstance(hosting, SftpHosting) and hosting.client_id == account_id

    @staticmethod
    def _access_limit(_hosting, _identity, _permission, *, context):
        assert context.access_account_id == "account-a"
        return 1


def _call(plugin, action, *, permission, resource_id="res_host_a", parameters=None,
          idem="synthetic-test-idem-0001", actor="user-a", account="account-a",
          deny_context_call=None):
    client = SimpleNamespace(access_account_id=account)
    identity = Identity(actor, account, "client", True)
    target_type = "hosting" if resource_id.startswith("res_host_") else "sftp_access"
    refs = ((target_type, resource_id), ("account", account),
            ("service", "service-sftp-a"))
    calls = []

    def require_current():
        calls.append("current")
        if (deny_context_call == len(calls) or account != "account-a"
                or actor != "user-a"):
            raise PermissionError("synthetic Core lease revoked")
        return True

    context = SimpleNamespace(plugin_id="sftp-manager", action_id=action,
        action_version="1.0.0", capability=permission, scope="resource",
        service_key="sftp-manager.access", resource_type=target_type,
        resource_id=resource_id, client=client, resource_refs=refs,
        require_current=require_current)
    return {"parameters": parameters or {}, "principal": SimpleNamespace(identity=identity),
        "client": client, "resource_id": resource_id, "idempotency_key": idem,
        "assistant_action_context": context}, calls


def _fixture(tmp_path):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    repository = SQLiteAccessRepository(private / "sftp.sqlite3")
    repository.initialize_schema()
    agent, registry = _Agent(), _Registry()
    return _Plugin(repository, agent, registry), repository, agent, registry


def test_synthetic_create_rotate_revoke_reuses_business_service_and_scopes_output(tmp_path):
    plugin, repository, agent, registry = _fixture(tmp_path)
    create, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", parameters={"label": "lab key", "public_key": _key(7)})
    created = create_access_action(plugin, **create)
    assert created["status"] == "active"
    assert created["port"] == 2223 and created["endpoint"] == "192.0.2.10"
    assert "public_key" not in repr(created) and "opaque-ref" not in repr(created)
    assert len([call for call in agent.calls if call[0] == "create"]) == 1

    replay, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", parameters={"label": "lab key", "public_key": _key(7)})
    assert create_access_action(plugin, **replay) == created
    assert len([call for call in agent.calls if call[0] == "create"]) == 1

    access_id = created["access_resource_id"]
    replace_call, _ = _call(plugin, "sftp-manager.access.replace_key",
        permission="sftp-manager:replace-key", resource_id=access_id,
        parameters={"public_key": _key(8)}, idem="synthetic-test-idem-0002")
    replaced = replace_access_key_action(plugin, **replace_call)
    assert replaced["status"] == "active" and replaced["fingerprint"] != created["fingerprint"]
    assert "public_key" not in repr(replaced)
    assert [call[0] for call in agent.calls] == ["create", "replace"]

    revoke_call, _ = _call(plugin, "sftp-manager.access.revoke",
        permission="sftp-manager:revoke", resource_id=access_id,
        parameters={"confirm": True}, idem="synthetic-test-idem-0003")
    revoked = revoke_access_action(plugin, **revoke_call)
    assert revoked["status"] == "revoked"
    assert repository.list_accesses("account-a", "res_host_a")[0].status == "revoked"
    assert registry.rows[access_id].status == "revoked"
    assert [call[0] for call in agent.calls] == ["create", "replace", "revoke"]


def test_cross_account_and_wrong_principal_cannot_create_or_touch_agent(tmp_path):
    plugin, _repository, agent, _registry = _fixture(tmp_path)
    call, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", resource_id="res_host_b", account="account-b",
        parameters={"label": "bad", "public_key": _key(9)})
    with pytest.raises(AssistantActionUnavailable):
        create_access_action(plugin, **call)
    call, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", actor="user-b",
        parameters={"label": "bad", "public_key": _key(9)})
    with pytest.raises(AssistantActionUnavailable):
        create_access_action(plugin, **call)
    assert agent.calls == []


def test_core_revalidation_denial_prevents_agent_mutation(tmp_path):
    plugin, repository, agent, _registry = _fixture(tmp_path)
    call, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", parameters={"label": "lab", "public_key": _key(7)},
        deny_context_call=4)
    with pytest.raises(Exception):
        create_access_action(plugin, **call)
    assert agent.calls == []
    assert repository.list_accesses("account-a", "res_host_a")[0].status == "pending"


def test_create_fails_closed_before_reserving_access_without_agent_backend(tmp_path):
    plugin, repository, agent, registry = _fixture(tmp_path)
    plugin._manager.agent = None
    call, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create",
        parameters={"label": "no-agent", "public_key": _key(10)})

    with pytest.raises(SftpHostingUnavailable) as error:
        create_access_action(plugin, **call)

    assert error.value.code == "agent_capabilities_unavailable"
    assert repository.list_accesses("account-a", "res_host_a") == ()
    assert agent.calls == []
    assert set(registry.rows) == {"res_host_a"}


def test_lost_agent_ack_recovers_by_read_only_receipt_without_redispatch(tmp_path):
    plugin, repository, agent, _registry = _fixture(tmp_path)
    agent.timeout_after_create_once = True
    kwargs, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", parameters={"label": "recover", "public_key": _key(7)})
    recovered = create_access_action(plugin, **kwargs)
    assert recovered["status"] == "active"
    access = repository.list_accesses("account-a", "res_host_a")[0]
    assert access.status == "active" and access.registry_resource_id
    assert len(agent.calls) == 1
    assert agent.operation_queries == [(
        "agent-a", access.operation_id, "create", access.access_id)]


def test_revalidation_revoked_after_agent_apply_marks_unpublished_access_unknown(tmp_path):
    plugin, repository, agent, registry = _fixture(tmp_path)
    kwargs, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", parameters={"label": "policy-change", "public_key": _key(7)},
        deny_context_call=6)
    with pytest.raises(SftpOperationUncertain):
        create_access_action(plugin, **kwargs)
    pending = repository.list_accesses("account-a", "res_host_a")[0]
    assert pending.status == "unknown"
    assert agent.calls and len(agent.calls) == 1
    assert pending.registry_resource_id is None
    assert not any(row.type == "sftp_access" for row in registry.rows.values())

    retried, _ = _call(plugin, "sftp-manager.hosting.create",
        permission="sftp-manager:create", parameters={"label": "policy-change", "public_key": _key(7)})
    result = create_access_action(plugin, **retried)
    assert result["status"] == "active"
    assert len(agent.calls) == 2 and agent.calls[0][3] == agent.calls[1][3]
