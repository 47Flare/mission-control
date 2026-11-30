"""Parsers for host-approved, read-only server certificate capabilities.

This module does not access servers or Core resources. Callers must obtain the
server reference and scope from an approved Core resource relation first.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from .adapters import _parse_time, _safe_name, _safe_fingerprint
from .models import CertificateRecord, ManagerKind, OperationalState

_REF = re.compile(r"[A-Za-z0-9._:-]{1,160}\Z")
_CONFIG_STATES = {"active", "inactive", "absent", "unknown"}
_ARTIFACT_STATES = {"present", "absent", "pending", "expired", "invalid", "unknown"}
_RENEWAL_MODES = {"native_automatic", "external", "manual", "disabled", "unknown"}
_RENEWAL_STATES = {"scheduled", "due", "running", "failed", "not_applicable", "unknown"}
_CHAIN_STATES = {"valid", "invalid", "incomplete", "unknown"}
_BINDING_STATES = {"matches_certificate", "configured_only", "certificate_only", "mismatch", "unknown"}


class ReadOnlyServerCertificatePort(Protocol):
    """Proposed host-owned port; its key and distribution require host approval."""

    def inventory(self, *, server_ref: str, managers: tuple[str, ...],
                  cursor: str | None, limit: int) -> Mapping[str, object]: ...

    def probe_origin(self, *, server_ref: str, hostname: str) -> Mapping[str, object]: ...


@dataclass(frozen=True, slots=True)
class ManagerInventoryItem:
    manager_id: ManagerKind
    manager_instance_ref: str | None
    certificate_ref: str | None
    lineage_ref: str | None
    configured_names: tuple[str, ...]
    certificate_sans: tuple[str, ...]
    configuration_state: str
    artifact_state: str
    renewal_mode: str
    renewal_state: str
    configured_binding_state: str
    record: CertificateRecord | None


@dataclass(frozen=True, slots=True)
class CertificateInventoryPage:
    server_ref: str
    observed_at: datetime
    next_cursor: str | None
    partial: bool
    items: tuple[ManagerInventoryItem, ...]


@dataclass(frozen=True, slots=True)
class OriginTlsObservation:
    server_ref: str
    sni: str
    observed_at: datetime
    handshake: str
    hostname_matches: bool | None
    chain_status: str
    issuer: str | None
    not_after: datetime | None
    fingerprint_sha256: str | None


def _ref(value: object, field: str, *, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str) or not _REF.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def _date(value: object, field: str, *, optional: bool = False) -> datetime | None:
    if optional and value is None:
        return None
    parsed = _parse_time(value)
    if parsed is None:
        raise ValueError(f"invalid {field}")
    return parsed


def _enum(value: object, allowed: set[str], field: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f"invalid {field}")
    return value


def _operational_state(artifact: str, chain: str, not_before: datetime | None,
                      not_after: datetime | None) -> OperationalState:
    now = datetime.now(timezone.utc)
    if artifact == "expired" or (not_after is not None and now >= not_after):
        return OperationalState.EXPIRED
    if artifact == "invalid" or chain == "invalid":
        return OperationalState.INVALID
    if artifact == "pending" or (not_before is not None and now < not_before):
        return OperationalState.AWAITING_VALIDATION
    if artifact == "present" and chain == "valid" and not_before is not None and not_after is not None:
        return OperationalState.ACTIVE
    return OperationalState.AWAITING_DIAGNOSIS


def _names(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 100:
        raise ValueError(f"invalid {field}")
    names = []
    for raw in value:
        name = _safe_name(raw)
        if not name:
            raise ValueError(f"invalid {field}")
        names.append(name)
    return tuple(dict.fromkeys(names))


def parse_inventory_page(raw: object, *, expected_server_ref: str) -> CertificateInventoryPage:
    """Validate bounded metadata from the approved Servers Manager read port."""
    if not isinstance(raw, Mapping) or raw.get("schema_version") != 1:
        raise ValueError("invalid certificate inventory response")
    server_ref = _ref(raw.get("server_ref"), "server_ref")
    if server_ref != expected_server_ref:
        raise ValueError("server certificate response scope mismatch")
    observed_at = _date(raw.get("observed_at"), "observed_at")
    cursor = raw.get("next_cursor")
    if cursor is not None and (not isinstance(cursor, str) or len(cursor) > 512):
        raise ValueError("invalid inventory cursor")
    partial = raw.get("partial")
    items_raw = raw.get("items")
    if type(partial) is not bool or not isinstance(items_raw, list) or len(items_raw) > 100:
        raise ValueError("invalid certificate inventory page")

    items: list[ManagerInventoryItem] = []
    for item in items_raw:
        if not isinstance(item, Mapping):
            raise ValueError("invalid certificate inventory item")
        try:
            manager = ManagerKind(item.get("manager_id"))
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid certificate manager") from exc
        if manager is ManagerKind.UNKNOWN:
            raise ValueError("unknown manager is not an inventory source")
        manager_instance = _ref(item.get("manager_instance_ref"), "manager_instance_ref", optional=True)
        certificate_ref = _ref(item.get("certificate_ref"), "certificate_ref", optional=True)
        lineage_ref = _ref(item.get("lineage_ref"), "lineage_ref", optional=True)
        configured = _names(item.get("configured_names", []), "configured_names")
        sans = _names(item.get("certificate_sans", []), "certificate_sans")
        config_state = _enum(item.get("configuration_state"), _CONFIG_STATES, "configuration state")
        artifact_state = _enum(item.get("artifact_state"), _ARTIFACT_STATES, "artifact state")
        renewal = item.get("renewal", {})
        if not isinstance(renewal, Mapping):
            raise ValueError("invalid renewal metadata")
        renewal_mode = _enum(renewal.get("mode"), _RENEWAL_MODES, "renewal mode")
        renewal_state = _enum(renewal.get("state"), _RENEWAL_STATES, "renewal state")
        if renewal.get("next_attempt_at") is not None:
            _date(renewal.get("next_attempt_at"), "next_attempt_at", optional=True)
        binding = item.get("configured_binding_state", "unknown")
        binding = _enum(binding, _BINDING_STATES, "configuration binding state")

        record = None
        if artifact_state in {"present", "expired", "invalid"}:
            primary = _safe_name(item.get("certificate_primary_name"))
            if primary is None and sans:
                primary = sans[0]
            if primary is None:
                raise ValueError("certificate artifact requires a public name")
            fingerprint = _safe_fingerprint(item.get("fingerprint_sha256"))
            if not fingerprint:
                raise ValueError("certificate artifact requires a SHA-256 fingerprint")
            chain = _enum(item.get("chain_status", "unknown"), _CHAIN_STATES, "chain status")
            issuer = item.get("issuer")
            if issuer is not None and (not isinstance(issuer, str) or len(issuer) > 240):
                raise ValueError("invalid certificate issuer")
            not_before = _date(item.get("not_before"), "not_before", optional=True)
            not_after = _date(item.get("not_after"), "not_after", optional=True)
            operational_state = _operational_state(artifact_state, chain, not_before, not_after)
            record = CertificateRecord(
                primary_name=primary, sans=tuple(name for name in sans if name != primary),
                manager=manager, issuer=issuer, issued_at=not_before, expires_at=not_after,
                fingerprint_sha256=fingerprint, chain_trusted=True if chain == "valid" else False if chain == "invalid" else None,
                auto_renewal=True if renewal_mode == "native_automatic" else False if renewal_mode == "disabled" else None,
                last_checked_at=observed_at, operational_state=operational_state,
                ownership_confirmed=False, source="manager_inventory",
                metadata={"artifact_state": artifact_state, "configuration_state": config_state,
                          "renewal_mode": renewal_mode, "renewal_state": renewal_state,
                          "configured_binding_state": binding, "manager_instance_ref": manager_instance,
                          "certificate_ref": certificate_ref, "lineage_ref": lineage_ref,
                          "configured_names": configured},
            )
        elif item.get("fingerprint_sha256") is not None or item.get("certificate_sans"):
            raise ValueError("certificate metadata conflicts with absent/pending artifact")

        items.append(ManagerInventoryItem(
            manager_id=manager, manager_instance_ref=manager_instance,
            certificate_ref=certificate_ref, lineage_ref=lineage_ref,
            configured_names=configured, certificate_sans=sans,
            configuration_state=config_state, artifact_state=artifact_state,
            renewal_mode=renewal_mode, renewal_state=renewal_state,
            configured_binding_state=binding, record=record,
        ))
    return CertificateInventoryPage(server_ref, observed_at, cursor, partial, tuple(items))


def parse_origin_observation(raw: object, *, expected_server_ref: str,
                             expected_hostname: str) -> OriginTlsObservation:
    """Validate one read-only host-side SNI handshake; never accepts an endpoint."""
    if not isinstance(raw, Mapping) or raw.get("schema_version") != 1:
        raise ValueError("invalid origin TLS observation")
    server_ref = _ref(raw.get("server_ref"), "server_ref")
    if server_ref != expected_server_ref:
        raise ValueError("origin TLS response scope mismatch")
    sni = _safe_name(raw.get("sni"))
    hostname = _safe_name(expected_hostname)
    if not sni or not hostname or sni != hostname:
        raise ValueError("origin TLS SNI mismatch")
    observed_at = _date(raw.get("observed_at"), "observed_at")
    handshake = _enum(raw.get("tls_handshake"), {"ok", "failed", "unavailable"}, "TLS handshake result")
    chain = _enum(raw.get("chain_status"), _CHAIN_STATES, "chain status")
    hostname_matches_result = raw.get("hostname_matches")
    if hostname_matches_result is not None and type(hostname_matches_result) is not bool:
        raise ValueError("invalid origin hostname result")
    if handshake == "ok" and hostname_matches_result is None:
        raise ValueError("successful origin handshake requires hostname result")
    issuer = raw.get("issuer")
    if issuer is not None and (not isinstance(issuer, str) or len(issuer) > 240):
        raise ValueError("invalid origin issuer")
    expiry = _date(raw.get("not_after"), "not_after", optional=True)
    fingerprint = _safe_fingerprint(raw.get("fingerprint_sha256"))
    if handshake == "ok" and not fingerprint:
        raise ValueError("successful origin handshake requires certificate fingerprint")
    return OriginTlsObservation(server_ref, sni, observed_at, handshake,
                                hostname_matches_result, chain, issuer, expiry, fingerprint)
