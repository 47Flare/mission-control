"""Explicit replaceable ports; the Core v1 SDK has no storage/worker/event API."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Mapping, Protocol, Sequence


@dataclass(frozen=True)
class Domain:
    id: str
    name: str
    account_id: str | None
    archived: bool
    verified: bool
    created_at: datetime
    updated_at: datetime
    hosting_type: str = "other"


@dataclass(frozen=True)
class Monitor:
    id: str
    domain_id: str
    url: str
    interval_seconds: int = 60
    timeout_seconds: int = 10
    accepted_status_min: int = 200
    accepted_status_max: int = 399
    enabled: bool = True


@dataclass(frozen=True)
class ProbeResult:
    monitor_id: str
    checked_at: datetime
    state: str
    status_code: int | None = None
    latency_ms: int | None = None
    error: str | None = None


HOSTING_TYPES = frozenset({"47FLARE_SHARED", "47FLARE_DEDICATED",
                           "CUSTOMER_MANAGED_HOST", "EXTERNAL_HOSTING"})
HOSTING_STATES = frozenset({"ACTIVE", "SUSPENDED", "ARCHIVED"})
DOMAIN_REGISTRY_API_VERSION = "1.0.0"


@dataclass(frozen=True)
class HostingServer:
    id: str
    key: str
    name: str
    hosting_type: str
    administrative_state: str
    created_at: datetime
    updated_at: datetime
    physical_owner: str = "unknown"
    managed_by: str = "47flare"
    description: str | None = None
    public_hostname: str | None = None
    public_connection_endpoint: str | None = None
    infrastructure_ref: str | None = None
    service_endpoints: Mapping[str, str] | None = None
    client_visible: bool = False
    client_visible_services: tuple[str, ...] = ()


@dataclass(frozen=True)
class HostingAssignment:
    id: str
    assignment_type: str
    resource_id: str
    server_id: str
    assigned_at: datetime
    ended_at: datetime | None = None
    metadata: Mapping[str, str] | None = None
    effective_target_type: str | None = None
    effective_target_ref: str | None = None


@dataclass(frozen=True)
class HostingServerView:
    """Safe client DTO; administrative references/endpoints are omitted."""
    id: str
    key: str
    name: str
    hosting_type: str
    administrative_state: str
    description: str | None
    service_endpoints: Mapping[str, str]


@dataclass(frozen=True)
class DomainRegistryView:
    id: str
    name: str
    account_id: str | None
    verified: bool
    archived: bool
    hosting_server_id: str | None




class DomainRepository(Protocol):
    """Atomic plugin-owned storage boundary; scopes are always explicit."""
    def get_domain(self, domain_id: str) -> Domain | None: ...
    def find_domain(self, canonical_name: str) -> Domain | None: ...
    def save_domain(self, domain: Domain) -> None: ...
    def list_domains(self, account_id: str | None = None) -> Sequence[Domain]: ...
    def get_state(self, key: str) -> Mapping[str, object] | None: ...
    def set_state(self, key: str, value: Mapping[str, object]) -> None: ...
    def transaction(self): ...


class HostingRepository(Protocol):
    """Separate registry persistence for hosting inventory and relations."""
    def get_server(self, server_id: str) -> HostingServer | None: ...
    def find_server(self, key: str) -> HostingServer | None: ...
    def list_servers(self, include_archived: bool = False) -> Sequence[HostingServer]: ...
    def save_server(self, server: HostingServer) -> None: ...
    def list_assignments(self, assignment_type: str,
                         resource_id: str | None = None) -> Sequence[HostingAssignment]: ...
    def save_assignment(self, assignment: HostingAssignment) -> None: ...
    def transaction(self): ...


class DomainInventoryPort(Protocol):
    """Version 1 public query surface for authorized consumers."""
    api_version: str
    def list_account_domains(self, account_id: str) -> Sequence[DomainRegistryView]: ...
    def get_domain(self, domain_id: str) -> DomainRegistryView | None: ...


class HostingInventoryPort(Protocol):
    """Version 1 public query surface; never returns infrastructure refs."""
    api_version: str
    def list_account_hosting_servers(self, account_id: str) -> Sequence[HostingServerView]: ...
    def get_domain_hosting(self, domain_id: str) -> HostingServerView | None: ...
    def get_hosting_server(self, server_id: str) -> HostingServerView | None: ...


class RegistryAccessService(Protocol):
    """Request-bound Core adapter; clients cannot pass identity/scope assertions."""
    def active_account_id(self) -> str | None: ...
    def is_superadmin(self) -> bool: ...
    def authorize(self, permission: str, *, account_id: str | None = None,
                  resource_id: str | None = None) -> bool: ...


class DNSResolver(Protocol):
    def txt_records(self, fqdn: str) -> Sequence[str]: ...
    def resolve(self, hostname: str, port: int) -> Sequence[str]: ...


class HTTPTransport(Protocol):
    """Must connect to one of the supplied resolved addresses, preserving TLS SNI."""
    def request(self, url: str, addresses: Sequence[str], timeout: float,
                max_bytes: int) -> tuple[int, Mapping[str, str], int]: ...


class EventSink(Protocol):
    """Durable structured event/outbox adapter; delivery is a separate concern."""
    def emit(self, event_type: str, payload: Mapping[str, object],
             idempotency_key: str) -> None: ...


class SchedulerPort(Protocol):
    """Host worker adapter: schedules a callable; plugin never starts a loop."""
    def register_periodic(self, job_name: str, interval_seconds: int, callback) -> None: ...


class MonitorRepository(Protocol):
    """Durable monitor/result/state store, separate from domain inventory."""
    def get_monitor(self, monitor_id: str) -> Monitor | None: ...
    def list_monitors(self) -> Sequence[Monitor]: ...
    def save_monitor(self, monitor: Monitor) -> None: ...
    def append_result(self, result: ProbeResult) -> None: ...
    def results(self, monitor_id: str, limit: int = 100) -> Sequence[ProbeResult]: ...
    def get_state(self, key: str) -> Mapping[str, object] | None: ...
    def set_state(self, key: str, value: Mapping[str, object]) -> None: ...
    def transaction(self): ...


class AccountDirectory(Protocol):
    """Host-authorized lookup for superadmin account association targets."""
    def exists(self, account_id: str) -> bool: ...


class Clock(Protocol):
    def now(self) -> datetime: ...


class Observability(Protocol):
    """Independent control-plane observations used to classify UNKNOWN safely."""
    def check_controls(self) -> Mapping[str, bool]: ...
