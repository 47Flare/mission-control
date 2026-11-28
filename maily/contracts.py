"""Stable Maily ports and consumer-facing DTOs.

These are feature contracts passed by the Core PluginContext configuration;
they are distinct from Core's own ``core.contracts.CoreServices`` API.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ContextManager, Mapping, Protocol, Sequence, runtime_checkable


@dataclass(frozen=True)
class EmailMailbox:
    """Non-secret mailbox reference safe to pass between dashboard modules."""
    address: str
    domain: str
    quota_bytes: int | None = None


@runtime_checkable
class IdentityPort(Protocol):
    def current_user(self) -> Mapping[str, Any]: ...
    def current_account_context(self, required: bool = True) -> Mapping[str, Any] | None: ...
    def current_client(self) -> Mapping[str, Any]: ...
    def is_superadmin(self) -> bool: ...
    def admin_subject(self) -> str | None: ...
    def value(self, key: str, default: Any = None) -> Any: ...
    def csrf_token(self) -> str: ...
    def invalidate_session(self) -> None: ...


@runtime_checkable
class AuthorizationPort(Protocol):
    def require_superadmin(self) -> None: ...
    def require_module(self, module: str, operation: str = "view") -> Any: ...
    def has_current_permission(self, module: str, operation: str = "view") -> bool: ...
    def authorize_user(self, db: Any, user_id: str, owner_client_id: str,
                       access_client_id: str, module: str, operation: str) -> bool: ...
    def require_csrf(self) -> None: ...
    def authorize_mailbox(self, actor_id: str, owner_client_id: str,
                          access_client_id: str, operation: str) -> bool: ...


@runtime_checkable
class ClientDirectoryPort(Protocol):
    def current_client(self) -> Mapping[str, Any]: ...
    def active_clients(self) -> Sequence[Mapping[str, Any]]: ...
    def is_active(self, db: Any, client_id: str) -> bool: ...
    def is_active_account(self, client_id: str) -> bool: ...


@runtime_checkable
class HostingPort(Protocol):
    def explicit_email_domains(self, client_id: str) -> Sequence[str]: ...
    def domain_email_authorized(self, client_id: str, domain: str) -> bool: ...
    def domain_has_any_assignment(self, domain: str) -> bool: ...
    def email_service_id(self, client_id: str, domain: str) -> str | None: ...


@runtime_checkable
class AuditPort(Protocol):
    def record(self, actor: str, action: str, resource: str, detail: str = "") -> None: ...


@runtime_checkable
class ConfigurationPort(Protocol):
    def get(self, name: str, default: Any = None) -> Any: ...
    def get_secret(self, name: str, default: str = "") -> str: ...


@runtime_checkable
class EmailRepositoryPort(Protocol):
    """Maily-owned persistence boundary.

    ``transaction`` is the unit-of-work boundary shared by catalog and journal
    operations. The repository owns connection lifetime and commit/rollback;
    callers must not open Core database connections themselves. Named methods
    remain the preferred API for cross-module reads.
    """
    def transaction(self) -> ContextManager[Any]: ...
    def resolve_active_mailbox(self, owner_client_id: str,
                               address: str) -> EmailMailbox | None: ...


@runtime_checkable
class StalwartReadPort(Protocol):
    def list_principals(self, resource_type: str) -> list[Mapping[str, Any]]: ...
    def list_dns_records(self, domain: str) -> list[Mapping[str, str]]: ...


@dataclass(frozen=True)
class MailyServices:
    identity: IdentityPort
    authorization: AuthorizationPort
    clients: ClientDirectoryPort
    hosting: HostingPort
    audit: AuditPort
    configuration: ConfigurationPort
    repository: EmailRepositoryPort
    resource_context: Any = None
    account_context: Any = None
    entitlements: Any = None
    plugin_context: Any = None
    account_directory: Any = None
    plugin_storage: Any = None
    client_context: Any = None
    customer_storage: Any = None


@runtime_checkable
class MailboxAuthorizationPort(Protocol):
    def resolve_authorized_mailbox(self, actor_id: str, client_id: str,
                                   address: str, operation: str = "view") -> EmailMailbox | None: ...


@runtime_checkable
class MailyPublicAPI(Protocol):
    """Public boundary for other modules; no SQLite schema or route knowledge."""
    def resolve_authorized_mailbox(self, actor_id: str, owner_client_id: str,
                                   access_client_id: str, address: str,
                                   operation: str = "view") -> EmailMailbox | None: ...
