"""Public Core API v1. Contracts contain no application imports or side effects."""
from dataclasses import dataclass, field
from typing import (TYPE_CHECKING, Any, Callable, Literal, Mapping, Protocol,
                    Sequence, runtime_checkable)

if TYPE_CHECKING:
    from .mail_outbox import CoreMailEnvelope, MailOutboxReceipt

CORE_API_VERSION = "1.1.0"


@dataclass(frozen=True)
class Identity:
    subject_id: str
    account_id: str | None
    role: str
    authenticated: bool = True


@dataclass(frozen=True)
class ClientContext:
    owner_account_id: str
    access_account_id: str
    delegated: bool = False


@dataclass(frozen=True)
class HostingContext:
    hosting_id: str
    owner_account_id: str


@dataclass(frozen=True)
class ResourceContext:
    """Host-resolved resource identity and owner; never constructed from browser claims."""

    resource_type: str
    resource_id: str
    owner_account_id: str
    active: bool = True


@dataclass(frozen=True)
class AuthorizationRequest:
    identity: Identity
    permission: str
    client: ClientContext | None = None
    hosting: HostingContext | None = None
    resource_id: str | None = None
    resource_context: ResourceContext | None = None


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str = ""
    delegation_id: str | None = None


class IdentityService(Protocol):
    def current_identity(self) -> Identity | None: ...


class SessionLifecycleService(Protocol):
    """Host-owned session transitions; authentication remains with the host."""

    def establish(self, identity: Identity) -> None: ...
    def rotate_csrf(self) -> str: ...
    def renew(self) -> bool: ...
    def expire(self) -> None: ...
    def invalidate(self) -> None: ...


class AuthorizationService(Protocol):
    def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision: ...


class DelegationService(Protocol):
    """Revalidate live delegation state so revocations take effect immediately."""

    def revalidate(self, delegation_id: str) -> bool: ...


class ClientContextResolver(Protocol):
    def __call__(self) -> ClientContext | None: ...


class HostingContextResolver(Protocol):
    def __call__(self, hosting_id: str) -> HostingContext | None: ...


class ResourceContextResolver(Protocol):
    """Resolve an opaque resource reference through a trusted host-owned source."""

    def __call__(self, resource_id: str,
                 resource_type: str | None = None) -> ResourceContext | None: ...


@dataclass(frozen=True)
class DashboardReadData:
    """Authorized data for one host-rendered Dashboard landing request."""

    tools: tuple[Mapping[str, Any], ...]
    client_links: tuple[tuple[str, str], ...]
    client_context: Mapping[str, Any] | None
    ticket_access: bool
    ticket_manage: bool
    unread: int
    context_count: int
    admin: bool


class DashboardReadModel(Protocol):
    """Host-owned, request-scoped read port for Dashboard landing data."""

    def read(self, identity: Identity) -> DashboardReadData: ...


@dataclass(frozen=True)
class DashboardPreferencesSnapshot:
    """One account-scoped read of Dashboard pins and storage availability."""

    enabled: bool
    pinned_paths: tuple[str, ...]


class DashboardPreferencesPort(Protocol):
    """Host-owned, request-scoped Dashboard pin preferences."""

    def read(self, identity: Identity,
             visible_tools: Sequence[Mapping[str, Any]]) -> DashboardPreferencesSnapshot: ...

    def update(self, identity: Identity, path: str,
               action: Literal["pin", "unpin"],
               visible_tools: Sequence[Mapping[str, Any]]) -> DashboardPreferencesSnapshot: ...


@dataclass(frozen=True)
class DashboardPreferenceScope:
    """Server-derived storage key for one principal and account context."""

    principal: str
    context_id: str
    access_id: str


@dataclass(frozen=True)
class DashboardPreferenceState:
    """Persisted pins plus whether the principal explicitly configured them."""

    configured: bool
    pinned_paths: tuple[str, ...]


class DashboardPreferencesStore(Protocol):
    """Replaceable store for account-scoped Dashboard pin records."""

    def available(self) -> bool: ...
    def read(self, scope: DashboardPreferenceScope) -> DashboardPreferenceState | None: ...
    def update(self, scope: DashboardPreferenceScope, path: str,
               action: Literal["pin", "unpin"], visible_paths: Sequence[str],
               default_paths: Sequence[str]) -> DashboardPreferenceState: ...


class AuditSink(Protocol):
    def emit(self, event: str, fields: Mapping[str, Any]) -> None: ...


class EventPublisher(Protocol):
    """Optional host-scoped event publication capability for plugins."""

    def publish(self, event_type: str, *, subject_ref: str,
                idempotency_key: str, payload: Mapping[str, Any] | None = None,
                correlation_id: str | None = None,
                schema_version: int = 1) -> str: ...


class SecretProvider(Protocol):
    def get_secret(self, name: str) -> str | None: ...


@runtime_checkable
class CoreMailEnqueuePort(Protocol):
    """Public enqueue-only mail capability supplied by the trusted Core host.

    Runtime-checkable conformance describes shape only; it is not an identity,
    authorization, or same-process security boundary.
    """

    def enqueue(self, envelope: "CoreMailEnvelope", *,
                idempotency_key: str) -> "MailOutboxReceipt": ...


@runtime_checkable
class CorePluginSettingsPort(Protocol):
    """Plugin-scoped account/user settings; global settings remain host-only."""

    def read(self, *, scope: str) -> Mapping[str, Any]: ...

    def write(self, *, scope: str, values: Mapping[str, Any],
              expected_revision: int) -> int: ...


class PluginPermissionLifecycle(Protocol):
    """Permanently revoke a plugin's user grants before deactivate/uninstall."""

    def revoke_plugin_permissions(self, plugin_id: str, actor_ref: str) -> None: ...


@dataclass(frozen=True)
class CoreServices:
    identity: IdentityService
    authorization: AuthorizationService
    audit: AuditSink
    secrets: SecretProvider | None = None
    delegation: DelegationService | None = None
    client_context: Callable[[], ClientContext | None] | None = None
    hosting_context: Callable[[str], HostingContext | None] | None = None
    # Optional feature ports are supplied by the trusted host composition root.
    # They are service objects, not configuration values or plugin discovery.
    plugin_ports: Mapping[str, Any] = field(default_factory=dict)
    # Optional transitional adapter; it never owns login or OAuth callbacks.
    sessions: SessionLifecycleService | None = None
    plugin_permission_lifecycle: PluginPermissionLifecycle | None = None
    # Optional host-owned resolver. Client plugin routes carrying resource_id
    # fail closed when this port is absent or cannot prove current ownership.
    resource_context: ResourceContextResolver | None = None


ServiceEntitlementResolver = Callable[
    [str, str], Sequence[tuple[str, str]]
]


@dataclass(frozen=True)
class PluginManifest:
    name: str
    version: str
    entrypoint: str
    api_min: str = CORE_API_VERSION
    api_max: str = CORE_API_VERSION
    dependencies: tuple[str, ...] = ()
    # Descriptive integration contract. Empty permissions are valid; any
    # protected routes still require a Core policy at registration time.
    features: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    navigation: tuple[Mapping[str, Any], ...] = ()
    configuration: tuple[str, ...] = ()
    # Optional typed schema. Legacy manifests keep using the key-only
    # `configuration` list and remain valid without this metadata.
    configuration_schema_version: int | None = None
    configuration_schema: Mapping[str, Any] | None = None
    email_integrations: tuple[str, ...] = ()
    event_subscriptions: tuple[str, ...] = ()
    ai_actions: tuple[str, ...] = ()
    integration_contract: bool = False
    # Optional capability rights granted by an explicitly associated logical
    # service. Values are declarations, never user grants; the host must still
    # confirm that the source plugin is enabled at authorization time.
    service_entitlements: Mapping[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    # Event types the plugin may request from a separately host-authorized publisher.
    event_types: tuple[str, ...] = ()


@dataclass(frozen=True)
class CoreConfig:
    values: Mapping[str, Any] = field(default_factory=dict)

    def for_plugin(self, name: str) -> Mapping[str, Any]:
        value = self.values.get(name, {})
        return dict(value) if isinstance(value, Mapping) else {}


class CorePlugin(Protocol):
    def register(self, context: "PluginContext") -> None: ...
    def initialize(self, context: "PluginContext") -> None: ...
    def shutdown(self, context: "PluginContext") -> None: ...
