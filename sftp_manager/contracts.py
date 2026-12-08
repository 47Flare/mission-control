"""Replaceable, host-owned integration ports for SFTP Manager v1."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Protocol, Sequence


@dataclass(frozen=True)
class SftpHosting:
    hosting_id: str
    client_id: str
    name: str
    primary_domain: str | None
    server_id: str
    server_name: str
    endpoint: str | None
    port: int | None
    host_key_fingerprint: str | None
    state: str
    management_state: str
    capabilities: frozenset[str]
    administrative_ref: str | None
    server_resource_id: str | None = None


@dataclass(frozen=True)
class SftpAccess:
    access_id: str
    client_id: str
    hosting_id: str
    label: str
    username: str
    public_key: str
    fingerprint: str
    status: str
    created_at: str
    principal_id: str = ""
    revoked_at: str | None = None
    operation_id: str | None = None
    registry_resource_id: str | None = None
    registry_revision: int | None = None
    registry_relation_id: str | None = None


@dataclass(frozen=True)
class AgentResult:
    operation_id: str
    status: str
    username: str | None = None
    details: Mapping[str, object] | None = None


class HostingResolver(Protocol):
    """Resolves Registry-authorized hosting references and approved SFTP targets."""

    def list_authorized(self, identity: object, client_id: str,
                        permission: str) -> Sequence[SftpHosting]: ...
    def list_for_admin(self) -> Sequence[SftpHosting]: ...
    def resolve(self, client_id: str, hosting_id: str) -> SftpHosting | None: ...


class AccessRepository(Protocol):
    """Plugin-owned persistence. Implementations must be transactional and durable."""

    def list_accesses(self, client_id: str, hosting_id: str,
                      limit: int = 100,
                      principal_id: str | None = None) -> Sequence[SftpAccess]: ...
    def get_access(self, access_id: str) -> SftpAccess | None: ...
    def begin_create(self, access: SftpAccess, idempotency_key: str,
                     max_active_accesses: int | None = None) -> SftpAccess: ...
    def finish_create(self, access_id: str, result: AgentResult) -> SftpAccess: ...
    def begin_revoke(self, access_id: str, idempotency_key: str) -> SftpAccess: ...
    def finish_revoke(self, access_id: str, result: AgentResult) -> SftpAccess: ...
    def begin_replace(self, access_id: str, public_key: str,
                      fingerprint: str, idempotency_key: str) -> SftpAccess: ...
    def finish_replace(self, access_id: str, public_key: str,
                       fingerprint: str, result: AgentResult) -> SftpAccess: ...
    def mark_operation_unknown(self, access_id: str, operation_id: str,
                               action: str) -> SftpAccess: ...
    def set_registry_reference(self, access_id: str, resource_id: str,
                               revision: int) -> SftpAccess: ...
    def set_registry_relation(self, access_id: str, relation_id: str) -> SftpAccess: ...
    def reserve_assistant_action_receipt(self, command_id: str, binding_digest: str,
                                        action_id: str, operation_id: str) -> bool: ...
    def complete_assistant_action_receipt(self, command_id: str, binding_digest: str,
                                          result: Mapping[str, object]) -> None: ...
    def mark_assistant_action_receipt_uncertain(self, command_id: str,
                                                binding_digest: str) -> None: ...
    def get_assistant_action_receipt(self, command_id: str,
                                    binding_digest: str) -> Mapping[str, object] | None: ...


class SftpAgent(Protocol):
    """Authenticated remote agent. Receives an inventory ref, never a path/command."""

    def capabilities(self, server_id: str) -> Mapping[str, object]: ...
    def create_access(self, server_id: str, administrative_ref: str,
                      access_id: str, operation_id: str,
                      public_key: str) -> AgentResult: ...
    def revoke_access(self, server_id: str, access_id: str,
                      operation_id: str) -> AgentResult: ...
    def replace_key(self, server_id: str, access_id: str, operation_id: str,
                    public_key: str) -> AgentResult: ...
    def list_accesses(self, server_id: str,
                      administrative_ref: str) -> Sequence[Mapping[str, object]]: ...
    def status(self, server_id: str) -> Mapping[str, object]: ...
    def get_operation(self, server_id: str, operation_id: str, action: str,
                      access_id: str) -> AgentResult: ...
