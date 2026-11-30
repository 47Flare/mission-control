"""Typed SSL domain models with no infrastructure or Core dependencies."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Mapping


class ManagerKind(StrEnum):
    CADDY = "caddy"
    CERTBOT = "certbot"
    UNKNOWN = "unknown"


class OperationalState(StrEnum):
    AWAITING_HOSTING = "awaiting_hosting"
    AWAITING_DIAGNOSIS = "awaiting_diagnosis"
    AWAITING_DNS = "awaiting_dns"
    AWAITING_VALIDATION = "awaiting_validation"
    ISSUING = "issuing"
    ACTIVE = "active"
    RENEWAL_DUE = "renewal_due"
    RENEWING = "renewing"
    ISSUANCE_FAILED = "issuance_failed"
    RENEWAL_FAILED = "renewal_failed"
    EXPIRED = "expired"
    INVALID = "invalid"
    NOT_APPLIED = "not_applied"
    MANAGER_UNKNOWN = "manager_unknown"
    MANAGEMENT_CONFLICT = "management_conflict"
    MONITORING_SUSPENDED = "monitoring_suspended"


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class CertificateRecord:
    """Public certificate metadata. Private keys and private-key paths are forbidden."""

    primary_name: str
    sans: tuple[str, ...] = ()
    account_id: str | None = None
    service_id: str | None = None
    server_id: str | None = None
    manager: ManagerKind = ManagerKind.UNKNOWN
    issuer: str | None = None
    issued_at: datetime | None = None
    expires_at: datetime | None = None
    fingerprint_sha256: str | None = None
    chain_trusted: bool | None = None
    auto_renewal: bool | None = None
    last_checked_at: datetime | None = None
    last_issued_at: datetime | None = None
    operational_state: OperationalState = OperationalState.AWAITING_DIAGNOSIS
    ownership_confirmed: bool = False
    source: str = "unknown"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def days_remaining(self) -> int | None:
        if self.expires_at is None:
            return None
        now = datetime.now(timezone.utc)
        expiry = self.expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return (expiry.astimezone(timezone.utc) - now).days

    def public_metadata(self) -> dict[str, Any]:
        """Return the allowlisted, secret-free Resource Registry projection."""
        data: dict[str, Any] = {
            "primary_name": self.primary_name,
            "manager": self.manager.value,
            "operational_state": self.operational_state.value,
        }
        if self.issuer:
            data["issuer"] = self.issuer
        if self.expires_at:
            data["expires_at"] = _iso(self.expires_at)
        if self.fingerprint_sha256:
            data["fingerprint_sha256"] = self.fingerprint_sha256
        return data


@dataclass(frozen=True, slots=True)
class Diagnostic:
    code: str
    severity: Severity
    technical_description: str
    customer_description: str
    evidence: Mapping[str, Any] = field(default_factory=dict)
    expected: str | None = None
    recommendation: str | None = None
    retry_automatically: bool = False
    conclusive: bool = True


@dataclass(frozen=True, slots=True)
class Observation:
    """Certificate observed at a public endpoint or at an origin server."""

    hostname: str
    source: str
    certificate: CertificateRecord | None
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    diagnostics: tuple[Diagnostic, ...] = ()


@dataclass(frozen=True, slots=True)
class DomainEligibility:
    domain: str
    account_id: str | None
    service_id: str | None
    server_id: str | None
    state: OperationalState


def filter_inventory(records, *, query: str = "", state: OperationalState | None = None,
                     manager: ManagerKind | None = None, sort_by: str = "primary_name",
                     descending: bool = False, limit: int = 100, offset: int = 0):
    """Filter an already-authorized account-scoped inventory page."""
    if sort_by not in {"primary_name", "expires_at", "manager", "operational_state"}:
        raise ValueError("unsupported inventory sort field")
    if not 1 <= limit <= 200 or not 0 <= offset <= 100000:
        raise ValueError("inventory pagination is outside allowed bounds")
    term = query.strip().casefold()
    selected = [record for record in records
                if (not term or term in record.primary_name.casefold()
                    or any(term in name.casefold() for name in record.sans))
                and (state is None or record.operational_state is state)
                and (manager is None or record.manager is manager)]
    def sort_key(record):
        value = getattr(record, sort_by)
        if sort_by == "manager":
            value = value.value
        elif sort_by == "operational_state":
            value = value.value
        return (value is None, str(value).casefold() if value is not None else "")

    selected.sort(key=sort_key, reverse=descending)
    return tuple(selected[offset:offset + limit])


def _iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()
