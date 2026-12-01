"""Domain Watcher models and replaceable adapters for Core API 1.1.0."""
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
    # Existing rows are conservatively unclassified until an explicit review.
    domain_kind: str = "legacy_unclassified"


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


RESOURCE_REGISTRY_VERSION = 1
RESOURCE_TYPE_DOMAIN = "domain"

class DomainRepository(Protocol):
    """Atomic plugin-owned storage boundary; scopes are always explicit."""
    def get_domain(self, domain_id: str) -> Domain | None: ...
    def find_domain(self, canonical_name: str) -> Domain | None: ...
    def save_domain(self, domain: Domain) -> None: ...
    def list_domains(self, account_id: str | None = None) -> Sequence[Domain]: ...
    def get_state(self, key: str) -> Mapping[str, object] | None: ...
    def set_state(self, key: str, value: Mapping[str, object]) -> None: ...
    def transaction(self): ...


class DNSResolver(Protocol):
    def txt_records(self, fqdn: str) -> Sequence[str]: ...
    def resolve(self, hostname: str, port: int) -> Sequence[str]: ...
    def resolve_with_timeout(self, hostname: str, port: int,
                             timeout: float) -> Sequence[str]: ...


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
    """Host-owned account/service lookup; values never come from request JSON."""
    def exists(self, account_id: str) -> bool: ...
    def service_id(self, account_id: str, provider_id: str) -> str | None: ...


class Clock(Protocol):
    def now(self) -> datetime: ...


class Observability(Protocol):
    """Independent control-plane observations used to classify UNKNOWN safely."""
    def check_controls(self) -> Mapping[str, bool]: ...
