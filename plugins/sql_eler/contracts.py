"""Structural typing for the public Core Plugin API v1 surface.

Runtime Core owns the concrete dataclasses and service implementations. This
module deliberately contains only protocols so the plugin can be imported and
tested without importing the host application.
"""
from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

CORE_API_VERSION = "1.0.0"


class Identity(Protocol):
    subject_id: str
    account_id: str | None
    role: str
    authenticated: bool


class ClientContext(Protocol):
    owner_account_id: str
    access_account_id: str
    delegated: bool


class HostingContext(Protocol):
    hosting_id: str
    owner_account_id: str


class AuthorizationRequest(Protocol):
    identity: Identity
    permission: str
    client: ClientContext | None
    hosting: HostingContext | None
    resource_id: str | None


class AuthorizationDecision(Protocol):
    allowed: bool
    reason: str
    delegation_id: str | None


class CoreServices(Protocol):
    identity: Any
    authorization: Any
    audit: Any
    delegation: Any
    client_context: Any
    hosting_context: Any


class CorePluginContext(Protocol):
    name: str
    services: CoreServices
    config: Mapping[str, Any]

    def add_blueprint(self, blueprint: Any, **options: Any) -> None: ...
    def add_menu_item(self, item: Mapping[str, Any]) -> None: ...
    def add_permission(self, permission: str) -> None: ...


class CorePluginAPI(Protocol):
    """Core v1 plugin lifecycle contract."""
    def register(self, context: CorePluginContext) -> None: ...
    def initialize(self, context: CorePluginContext) -> None: ...
    def shutdown(self, context: CorePluginContext) -> None: ...


@runtime_checkable
class LegacyCoreDatabaseAPI(Protocol):
    """Deprecated G30 interface, retained only for repository migration tests."""
    api_version: str

    def resolve_database_access(self, database_id: str) -> Mapping | None: ...
    def authorize_database_access(self, context: Mapping) -> bool: ...
    def record_database_audit(self, event: Mapping) -> None: ...


# Kept for compatibility with G30 callers. The Core v1 contract is the
# inclusive semantic-version interval 1.0.0..1.0.0 in manifest.json.
CORE_API_MAJOR = 1
CORE_API_MIN_MINOR = 0
CORE_API_MAX_MINOR_EXCLUSIVE = 2
