"""Public Core API v1. Contracts contain no application imports or side effects."""
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Mapping, Protocol, Sequence

CORE_API_VERSION = "1.1.0"
RESOURCE_AUTHORIZATION_CONTRACT_VERSION = "1.1.0"
PLUGIN_AUDIT_EVENT_CONTRACT_VERSION = "1.0.0"
DOMAIN_OWNERSHIP_CONTRACT_VERSION = "1.0.0"
NOTIFICATION_DELIVERY_GUARD_CONTRACT_VERSION = "1.1.0"
ASSISTANT_ACTION_CONTEXT_CONTRACT_VERSION = "1.0.0"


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


class AssistantActionContext(Protocol):
    """Host-minted view bound to one live assistant action handler call."""
    plugin_id: str
    action_id: str
    action_version: str
    capability: str
    scope: Literal["user", "account", "resource"]
    client: ClientContext | None
    service_key: str | None
    resource_type: str | None
    resource_id: str | None
    resource_refs: Sequence[tuple[str, str]]

    def require_current(self) -> bool: ...


@dataclass(frozen=True)
class HostAuthorizedPluginReadContext:
    """In-process context minted by Core after request authorization checks."""
    account_id: str | None
    caller_plugin_id: str
    role: str
    authorization_checked: bool
    service_active: bool
    plugin_active: bool


@dataclass(frozen=True)
class HostingContext:
    hosting_id: str
    owner_account_id: str


@dataclass(frozen=True)
class AuthorizationRequest:
    identity: Identity
    permission: str
    client: ClientContext | None = None
    hosting: HostingContext | None = None
    resource_id: str | None = None
    # Optional extension for resource-scoped plugin actions; default preserves v1 callers.
    resource_type: str | None = None


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str = ""
    delegation_id: str | None = None


@dataclass(frozen=True)
class NotificationEligibilityContext:
    """Minimal event context supplied to a host-approved delivery guard."""

    event_id: str
    plugin_id: str
    account_id: str
    event_type: str
    service_key: str
    service_id: str
    permission: str
    resource_id: str
    notification_ref: str
    channel: str


@dataclass(frozen=True)
class NotificationEligibilityDecision:
    """Typed fail-closed result from an approved plugin eligibility guard."""

    eligible: bool
    code: str = "eligible"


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


class AccountContextResolver(Protocol):
    """Resolve an active account for the currently authenticated Superadmin."""
    def __call__(self, account_id: str) -> ClientContext | None: ...


@dataclass(frozen=True)
class ResourceAuthorizationGrant:
    """Opaque Core-issued grant scoped to one admin operation and resource."""

    authorization_ref: str
    expires_at: str
    operation: str
    permission: str


class ResourceAuthorizationView(Protocol):
    """Plugin-scoped request API for explicit Superadmin resource operations."""

    def authorize(self, *, account_id: str, resource_type: str,
                  resource_id: str, operation: str, service_key: str,
                  ttl_seconds: int = 60) -> ResourceAuthorizationGrant: ...
    def revalidate(self, authorization_ref: str, *, operation: str,
                   resource_id: str) -> bool: ...
    def revoke(self, authorization_ref: str) -> bool: ...


class PluginStorage(Protocol):
    """Private SQLite storage bound by the host to one approved plugin."""
    def connect(self) -> Any: ...
    def transaction(self, mode: str = "IMMEDIATE") -> Any: ...
    def migrate(self, migrations: Mapping[int, Callable], *,
                target_version: int | None = None) -> int: ...


class PluginStorageProvider(Protocol):
    """Host-only factory; PluginManager scopes it before plugin access."""
    def for_plugin(self, plugin_id: str) -> PluginStorage: ...


class ServiceEntitlementsView(Protocol):
    """Read the active package's numeric ceilings for an authorized service."""
    def limits_for_service(self, service_key: str, *, permission: str,
                           context: ClientContext | None = None) -> Mapping[str, Mapping[str, Any]]: ...


class DomainOwnershipView(Protocol):
    """Read-only Core-owned domain associations in an authorized account scope."""
    def list_domains(self, *, context: ClientContext | None = None,
                     limit: int = 50) -> Sequence[Mapping[str, Any]]: ...


class DomainOwnershipProvider(Protocol):
    """Host provider that binds the domain directory to one approved plugin."""
    def for_plugin(self, plugin_id: str) -> DomainOwnershipView: ...


class HostingContextResolver(Protocol):
    def __call__(self, hosting_id: str) -> HostingContext | None: ...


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


@dataclass(frozen=True)
class UserPreferencesSnapshot:
    """Language and theme preferences for the authenticated principal."""

    language_preference: Literal["auto", "pt-PT", "en"]
    language: Literal["pt-PT", "en"]
    theme: Literal["system", "light", "dark"]


class UserPreferencesProvider(Protocol):
    """Request-bound preferences. Callers cannot select another principal."""

    def current(self) -> UserPreferencesSnapshot: ...
    def update_current(self, *, language: str | None = None,
                       theme: str | None = None) -> UserPreferencesSnapshot: ...


class AuditSink(Protocol):
    """Core-owned sink used by host services and lifecycle events."""
    def emit(self, event: str, fields: Mapping[str, Any]) -> None: ...


class PluginAuditEventSink(AuditSink, Protocol):
    """Core-bound plugin view for durable audit and best-effort technical events."""
    def emit(self, event: str, fields: Mapping[str, Any], *,
             context: ClientContext | None = None) -> None: ...
    def emit_log(self, event: str, fields: Mapping[str, Any], *,
                 context: ClientContext | None = None) -> bool: ...


class SecretProvider(Protocol):
    def get_secret(self, name: str) -> str | None: ...


class PluginPermissionLifecycle(Protocol):
    """Permanently revoke a plugin's user grants before deactivate/uninstall."""

    def revoke_plugin_permissions(self, plugin_id: str, actor_ref: str) -> None: ...


class PluginConfigurationView(Protocol):
    """Read-only settings for the plugin that received this view."""
    def get(self, key: str, default: Any = None) -> Any: ...
    def get_secret(self, key: str) -> str | None: ...


class PluginConfigurationProvider(Protocol):
    """Host provider; PluginManager scopes it before exposing it to a plugin."""
    def for_plugin(self, plugin_id: str, fields: Sequence[Mapping[str, Any]]) -> PluginConfigurationView: ...


class PluginAccountDirectory(Protocol):
    """Plugin-scoped account resolution without client account enumeration."""
    def list_active(self) -> Sequence[Mapping[str, str]]: ...
    def selected(self, *, permission: str) -> ClientContext | None: ...
    def resolve(self, account_id: str, *, permission: str | None = None,
                context: ClientContext | None = None) -> ClientContext | None: ...
    def exists(self, account_id: str, *, permission: str | None = None,
               context: ClientContext | None = None) -> bool: ...


class PluginEventPublisher(Protocol):
    """Publish and inspect declared events within the current authorized account."""
    def publish(self, event_type: str, *, idempotency_key: str,
                permission: str, payload: Mapping[str, Any]) -> str: ...
    def notification_status(self, event_id: str) -> Mapping[str, Any] | None: ...


class PeriodicTaskRegistration(Protocol):
    """Register only a manifest-declared callback for the host worker."""
    def register_periodic_task(self, task_id: str, handler: Callable[[], Any]) -> None: ...


class ResourceRegistryView(Protocol):
    """Plugin-scoped access to resources in an authorized Core account context."""
    def register(self, account_id: str, service_id: str, resource_type: str,
                 external_ref: str, metadata: Mapping[str, Any]) -> Any: ...
    def update(self, resource_id: str, *, expected_revision: int,
               metadata: Mapping[str, Any] | None = None,
               status: str | None = None, service_id: str | None = None) -> Any: ...
    def invalidate(self, resource_id: str, *, expected_revision: int) -> Any: ...
    def relate(self, source_id: str, relation_type: str, target_id: str) -> Any: ...
    def unrelate(self, relation_id: str) -> None: ...
    def discover(self, resource_type: str, *, permission: str,
                 context: ClientContext | None = None) -> Sequence[Any]: ...
    def get(self, resource_id: str, *, permission: str,
            context: ClientContext | None = None) -> Any | None: ...
    def related(self, resource_id: str, relation_type: str,
                *, permission: str,
                context: ClientContext | None = None) -> Sequence[Any]: ...
    def discover_services(self, resource_type: str,
                          *, permission: str,
                          context: ClientContext | None = None) -> Sequence[Mapping[str, Any]]: ...
    def own_services(self, *, permission: str | None = None,
                     context: ClientContext | None = None) -> Sequence[Mapping[str, Any]]: ...
    def resolve_service_id(self, service_key: str, *, permission: str | None = None,
                           context: ClientContext | None = None) -> str | None: ...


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
    plugin_configuration: PluginConfigurationProvider | None = None
    # Optional generic cross-plugin resource index. PluginManager exposes only
    # a provider-scoped view to explicitly approved sources.
    resource_registry: Any | None = None
    # Optional request-bound preferences for authenticated Core/plugin views.
    user_preferences: UserPreferencesProvider | None = None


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
    email_integrations: tuple[str, ...] = ()
    ai_actions: tuple[str, ...] = ()
    integration_contract: bool = False
    # Experimental typed action metadata; legacy ai_actions remains unchanged.
    assistant_actions: tuple[Mapping[str, Any], ...] = ()
    # Declarative form fields, separate from legacy key-only configuration.
    configuration_schema: tuple[Mapping[str, Any], ...] = ()
    # Optional Resource Registry v1 additive extension. These declarations
    # describe ownership/relation shapes; they do not grant consumer read access.
    resource_registry_version: int | None = None
    resource_types: tuple[Mapping[str, Any], ...] = ()
    resource_relations: tuple[Mapping[str, Any], ...] = ()
    email_templates: tuple[str, ...] = ()
    events: tuple[str, ...] = ()
    # Optional, host-approved notification rendering and recipient policy.
    notification_events: tuple[Mapping[str, Any], ...] = ()
    periodic_tasks: tuple[Mapping[str, Any], ...] = ()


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
