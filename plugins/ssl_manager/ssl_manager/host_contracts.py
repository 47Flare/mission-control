"""Parsers for host-approved, read-only server certificate capabilities.

This module does not access servers or Core resources. Callers must obtain the
server reference and scope from an approved Core resource relation first.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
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
_MAX_AUTHORIZED_DOMAIN_REFS = 500
_MAX_INVENTORY_PAGE = 100
_DNS_DOMAIN_REF = re.compile(r"res_[a-f0-9]{32}\Z")
_INVENTORY_FIELDS = {
    "schema_version", "server_ref", "observed_at", "next_cursor", "partial", "status", "items", "errors",
}
_INVENTORY_ITEM_FIELDS = {
    "manager_id", "manager_instance_ref", "certificate_ref", "lineage_ref",
    "configured_names", "certificate_sans", "configuration_state", "artifact_state",
    "renewal", "configured_binding_state", "fingerprint_sha256", "chain_status",
    "issuer", "not_before", "not_after", "source_observed_at",
}
_RENEWAL_FIELDS = {"mode", "state", "next_attempt_at"}


class ReadOnlyServerCertificatePort(Protocol):
    """Proposed host-owned port; its key and distribution require host approval."""

    def inventory(self, *, server_ref: str, authorized_domain_refs: tuple[str, ...],
                  cursor: str | None = None, limit: int = 100) -> Mapping[str, object]: ...


class ReadOnlyServerOriginTlsProbePort(Protocol):
    """Separate authenticated request capability; never a worker inventory port."""

    def probe_origin(self, *, server_ref: str,
                     domain_ref: str) -> Mapping[str, object]: ...


@dataclass(frozen=True, slots=True)
class ManagerInventoryItem:
    manager_id: ManagerKind
    manager_instance_ref: str | None
    certificate_ref: str | None
    lineage_ref: str | None
    domain_refs: tuple[str, ...]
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
    domain_ref: str
    server_ref: str
    sni: str
    observed_at: datetime
    handshake: str
    hostname_matches: bool | None
    chain_status: str
    issuer: str | None
    not_after: datetime | None
    fingerprint_sha256: str | None


@dataclass(frozen=True, slots=True)
class DomainDnsRecordSnapshot:
    record_type: str
    query_name: str | None
    answer_status: str
    records: tuple[str, ...]
    dnssec_state: str
    ttl_seconds: int | None
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class DomainCaaPolicySnapshot:
    query_name: str | None
    effective_name: str | None
    checked_names: tuple[str, ...]
    records: tuple[str, ...]
    policy_status: str
    complete: bool
    dnssec_state: str
    ttl_seconds: int | None
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class DomainDnsDiagnosticSnapshot:
    domain_ref: str
    query_name: str | None
    answers: tuple[DomainDnsRecordSnapshot, ...]
    caa_policy: DomainCaaPolicySnapshot
    dnssec_state: str
    proxy_state: str = "indeterminate"


class DomainDnsSnapshotPort(Protocol):
    """Candidate Core port; only receives a Registry-authorized Domain ref."""

    def query(self, domain_ref: str, record_type: str, *, permission: str,
              context=None): ...

    def query_caa_policy(self, domain_ref: str, *, permission: str,
                         context=None, max_ancestors: int = 5): ...


def read_domain_dns_diagnostics(port: DomainDnsSnapshotPort | None, *,
                                domain_ref: str,
                                permission: str) -> DomainDnsDiagnosticSnapshot:
    """Read bounded DNS evidence through the Core domain-ref-scoped port.

    The caller must first resolve ``domain_ref`` with its current
    ``context.resources`` view. The Core port independently reauthorizes and
    revalidates the ref around each DNS query; this helper never takes a name,
    resolver, endpoint, or expected address from the browser.
    """
    if not isinstance(domain_ref, str) or not _DNS_DOMAIN_REF.fullmatch(domain_ref):
        raise ValueError("invalid domain ref")
    if permission != "ssl-manager:diagnose":
        raise ValueError("DNS diagnostics require ssl-manager:diagnose")
    query = getattr(port, "query", None) if port is not None else None
    query_caa = getattr(port, "query_caa_policy", None) if port is not None else None
    if not callable(query) or not callable(query_caa):
        raise RuntimeError("domain DNS snapshot capability unavailable")

    def failure(record_type: str, exc: Exception) -> DomainDnsRecordSnapshot:
        code = getattr(exc, "code", None)
        safe_code = (code if isinstance(code, str) and
                     re.fullmatch(r"domain_dns_[a-z0-9_]{1,64}", code)
                     else "domain_dns_unavailable")
        return DomainDnsRecordSnapshot(record_type, None, "unavailable", (),
                                       "indeterminate", None, safe_code)

    def dns_name(value: object, field: str, *, allow_single: bool = False) -> str:
        name = _safe_name(value)
        if (not name and allow_single and isinstance(value, str)
                and len(value) <= 63 and re.fullmatch(
                    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", value)):
            name = value.lower()
        if not name or name.startswith("*."):
            raise ValueError(f"invalid DNS {field}")
        return name

    def common(raw: object, record_type: str):
        if getattr(raw, "domain_ref", None) != domain_ref:
            raise ValueError("DNS result domain scope mismatch")
        if getattr(raw, "record_type", None) != record_type:
            raise ValueError("DNS result type mismatch")
        query_name = dns_name(getattr(raw, "query_name", None), "query name")
        # Resolver canonical_name may be the target reached through a CNAME;
        # the authorized query name still comes from the Registry ref.
        dns_name(getattr(raw, "canonical_name", None), "canonical name")
        dnssec = getattr(raw, "dnssec_state", None)
        if dnssec not in {"secure", "indeterminate"}:
            raise ValueError("invalid DNSSEC state")
        if getattr(raw, "proxy_state", None) != "indeterminate":
            raise ValueError("unapproved DNS proxy classification")
        ttl = getattr(raw, "ttl_seconds", None)
        if ttl is not None and (type(ttl) is not int or ttl < 0):
            raise ValueError("invalid DNS TTL")
        return query_name, dnssec, ttl

    answers = []
    for record_type in ("A", "AAAA", "CNAME"):
        try:
            raw = query(domain_ref, record_type, permission=permission)
            query_name, dnssec, ttl = common(raw, record_type)
            answer_status = getattr(raw, "answer_status", None)
            if answer_status not in {"answer", "no_data"}:
                raise ValueError("invalid DNS answer status")
            pairs = getattr(raw, "records", None)
            if not isinstance(pairs, (tuple, list)) or len(pairs) > 32:
                raise ValueError("invalid DNS records")
            values = []
            for item in pairs:
                if (not isinstance(item, (tuple, list)) or len(item) != 2
                        or item[0] != record_type or not isinstance(item[1], str)
                        or len(item[1]) > 8192 or any(ch in item[1] for ch in "\r\n\x00")):
                    raise ValueError("invalid DNS record value")
                value = item[1]
                if record_type in {"A", "AAAA"}:
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError:
                        raise ValueError("invalid DNS address") from None
                    expected_version = 4 if record_type == "A" else 6
                    if address.version != expected_version:
                        raise ValueError("DNS address family mismatch")
                    value = address.compressed
                elif not dns_name(value, "CNAME target"):
                    raise ValueError("invalid CNAME target")
                values.append(value)
            if ((answer_status == "answer" and not values)
                    or (answer_status == "no_data" and values)):
                raise ValueError("DNS answer status conflicts with records")
            answers.append(DomainDnsRecordSnapshot(
                record_type, query_name, answer_status, tuple(dict.fromkeys(values)),
                dnssec, ttl))
        except Exception as exc:
            answers.append(failure(record_type, exc))

    try:
        raw_caa = query_caa(domain_ref, permission=permission, max_ancestors=5)
        if getattr(raw_caa, "domain_ref", None) != domain_ref:
            raise ValueError("CAA result domain scope mismatch")
        caa_query_name = dns_name(getattr(raw_caa, "query_name", None), "CAA query name")
        caa_dnssec = getattr(raw_caa, "dnssec_state", None)
        if caa_dnssec not in {"secure", "indeterminate"}:
            raise ValueError("invalid CAA DNSSEC state")
        if getattr(raw_caa, "proxy_state", None) != "indeterminate":
            raise ValueError("unapproved DNS proxy classification")
        caa_ttl = getattr(raw_caa, "ttl_seconds", None)
        if caa_ttl is not None and (type(caa_ttl) is not int or caa_ttl < 0):
            raise ValueError("invalid CAA TTL")
        effective = getattr(raw_caa, "effective_name", None)
        if effective is not None:
            effective = dns_name(effective, "effective name", allow_single=True)
        checked = getattr(raw_caa, "checked_names", None)
        if not isinstance(checked, (tuple, list)) or not 1 <= len(checked) <= 5:
            raise ValueError("invalid checked CAA names")
        checked_names = tuple(dns_name(item, "checked name", allow_single=True)
                              for item in checked)
        if checked_names[0] != caa_query_name:
            raise ValueError("CAA ancestor search does not start at the Domain")
        policy_status = getattr(raw_caa, "policy_status", None)
        complete = getattr(raw_caa, "complete", None)
        if type(complete) is not bool or policy_status not in {"found", "not_found", "incomplete"}:
            raise ValueError("invalid CAA policy status")
        records_raw = getattr(raw_caa, "records", None)
        if not isinstance(records_raw, (tuple, list)) or len(records_raw) > 32:
            raise ValueError("invalid CAA records")
        caa_records = []
        for item in records_raw:
            if (not isinstance(item, (tuple, list)) or len(item) != 2
                    or item[0] != "CAA" or not isinstance(item[1], str)
                    or len(item[1]) > 8192 or any(ch in item[1] for ch in "\r\n\x00")):
                raise ValueError("invalid CAA record value")
            caa_records.append(item[1])
        expected_policy = {
            "found": (effective is not None and complete and bool(caa_records)),
            "not_found": (effective is None and complete and not caa_records),
            "incomplete": (effective is None and not complete and not caa_records),
        }
        if not expected_policy[policy_status]:
            raise ValueError("CAA policy status conflicts with records")
        if effective is not None and effective not in checked_names:
            raise ValueError("CAA effective name was not checked")
        caa_policy = DomainCaaPolicySnapshot(
            caa_query_name, effective, checked_names, tuple(caa_records),
            policy_status, complete, caa_dnssec, caa_ttl)
    except Exception as exc:
        code = getattr(exc, "code", None)
        safe_code = (code if isinstance(code, str) and
                     re.fullmatch(r"domain_dns_[a-z0-9_]{1,64}", code)
                     else "domain_dns_unavailable")
        caa_policy = DomainCaaPolicySnapshot(
            None, None, (), (), "unavailable", False, "indeterminate", None,
            safe_code)

    names = [item.query_name for item in answers if item.query_name]
    if caa_policy.query_name:
        names.append(caa_policy.query_name)
    if len(set(names)) > 1:
        raise ValueError("DNS snapshots disagree on the canonical query name")
    query_name = names[0] if names else None
    states = [item.dnssec_state for item in answers]
    states.append(caa_policy.dnssec_state)
    dnssec_state = "secure" if all(
        state == "secure" for state in states) and all(
            item.answer_status != "unavailable" for item in answers) and caa_policy.error_code is None \
        else "indeterminate"
    return DomainDnsDiagnosticSnapshot(
        domain_ref, query_name, tuple(answers), caa_policy,
        dnssec_state, proxy_state="indeterminate")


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


def parse_inventory_page(raw: object, *, expected_server_ref: str,
                         authorized_domain_refs: tuple[str, ...] | None = None) -> CertificateInventoryPage:
    """Validate bounded metadata from the approved Servers Manager read port."""
    if (not isinstance(raw, Mapping) or raw.get("schema_version") != 1
            or not set(raw).issubset(_INVENTORY_FIELDS)
            or not {"schema_version", "server_ref", "observed_at", "next_cursor",
                    "partial", "status", "items", "errors"}.issubset(raw)):
        raise ValueError("invalid certificate inventory response")
    server_ref = _ref(raw.get("server_ref"), "server_ref")
    if server_ref != expected_server_ref:
        raise ValueError("server certificate response scope mismatch")
    observed_at = _date(raw.get("observed_at"), "observed_at")
    cursor = raw.get("next_cursor")
    if cursor is not None and (not isinstance(cursor, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{1,512}", cursor)):
        raise ValueError("invalid inventory cursor")
    partial = raw.get("partial")
    status = raw.get("status")
    errors = raw.get("errors")
    items_raw = raw.get("items")
    if (type(partial) is not bool or status not in {"complete", "partial", "unavailable"}
            or partial != (status != "complete")
            or not isinstance(errors, list) or len(errors) > 2
            or not isinstance(items_raw, list) or len(items_raw) > 100):
        raise ValueError("invalid certificate inventory page")
    if status == "complete" and (cursor is not None or errors):
        raise ValueError("invalid complete inventory response")
    if status == "unavailable" and (items_raw or cursor is not None or len(errors) < 2):
        raise ValueError("invalid unavailable inventory response")
    if status == "partial" and not cursor and not errors:
        raise ValueError("partial inventory response requires cursor or errors")
    if status == "partial" and len(items_raw) == 100 and cursor is None:
        raise ValueError("partial full page requires cursor")
    for error in errors:
        if (not isinstance(error, Mapping) or set(error) != {"manager_id", "code"}
                or error.get("manager_id") not in {"caddy", "certbot"}
                or error.get("code") not in {"MANAGER_UNAVAILABLE", "SERVER_UNAVAILABLE", "PARTIAL_RESULT"}):
            raise ValueError("invalid inventory error")

    items: list[ManagerInventoryItem] = []
    # The host projection contains only names already intersected with these refs;
    # the Registry refs themselves are intentionally not exposed in the DTO.
    for item in items_raw:
        if not isinstance(item, Mapping) or not set(item).issubset(_INVENTORY_ITEM_FIELDS):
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
        item_domain_refs = ()
        configured = _names(item.get("configured_names", []), "configured_names")
        sans = _names(item.get("certificate_sans", []), "certificate_sans")
        config_state = _enum(item.get("configuration_state"), _CONFIG_STATES, "configuration state")
        artifact_state = _enum(item.get("artifact_state"), _ARTIFACT_STATES, "artifact state")
        renewal = item.get("renewal", {})
        if not isinstance(renewal, Mapping) or not set(renewal).issubset(_RENEWAL_FIELDS):
            raise ValueError("invalid renewal metadata")
        renewal_mode = _enum(renewal.get("mode"), _RENEWAL_MODES, "renewal mode")
        renewal_state = _enum(renewal.get("state"), _RENEWAL_STATES, "renewal state")
        if renewal.get("next_attempt_at") is not None:
            _date(renewal.get("next_attempt_at"), "next_attempt_at", optional=True)
        binding = item.get("configured_binding_state", "unknown")
        binding = _enum(binding, _BINDING_STATES, "configuration binding state")

        record = None
        if artifact_state in {"present", "expired", "invalid"}:
            primary = sans[0] if sans else None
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
            domain_refs=item_domain_refs,
            configured_names=configured, certificate_sans=sans,
            configuration_state=config_state, artifact_state=artifact_state,
            renewal_mode=renewal_mode, renewal_state=renewal_state,
            configured_binding_state=binding, record=record,
        ))
    return CertificateInventoryPage(server_ref, observed_at, cursor, partial, tuple(items))


def read_authorized_inventory(port: ReadOnlyServerCertificatePort | None, *,
                              server_ref: str,
                              authorized_domain_refs: tuple[str, ...],
                              cursor: str | None = None,
                              limit: int = _MAX_INVENTORY_PAGE) -> CertificateInventoryPage:
    """Read one bounded page using only Core-authorized opaque resource refs."""
    server_ref = _ref(server_ref, "server_ref")
    if (not isinstance(authorized_domain_refs, tuple)
            or len(authorized_domain_refs) > _MAX_AUTHORIZED_DOMAIN_REFS):
        raise ValueError("invalid authorized_domain_refs")
    domain_refs = tuple(_ref(ref, "domain_ref") for ref in authorized_domain_refs)
    if len(set(domain_refs)) != len(domain_refs):
        raise ValueError("duplicate authorized_domain_ref")
    if type(limit) is not int or not 1 <= limit <= _MAX_INVENTORY_PAGE:
        raise ValueError("invalid inventory page limit")
    if cursor is not None and (not isinstance(cursor, str) or len(cursor) > 512):
        raise ValueError("invalid inventory cursor")
    inventory = getattr(port, "inventory", None) if port is not None else None
    if not callable(inventory):
        raise RuntimeError("server certificate source capability unavailable")
    raw = inventory(server_ref=server_ref, authorized_domain_refs=domain_refs,
                    cursor=cursor, limit=limit)
    return parse_inventory_page(raw, expected_server_ref=server_ref,
                                authorized_domain_refs=domain_refs)


def parse_origin_observation(raw: object, *, expected_server_ref: str,
                             expected_domain_ref: str) -> OriginTlsObservation:
    """Validate a handshake bound to Core-authorized server and domain refs."""
    if not isinstance(raw, Mapping) or raw.get("schema_version") != 1:
        raise ValueError("invalid origin TLS observation")
    domain_ref = _ref(raw.get("domain_ref"), "domain_ref")
    if domain_ref != expected_domain_ref:
        raise ValueError("origin TLS domain scope mismatch")
    server_ref = _ref(raw.get("server_ref"), "server_ref")
    if server_ref != expected_server_ref:
        raise ValueError("origin TLS server scope mismatch")
    sni = _safe_name(raw.get("sni"))
    if not sni:
        raise ValueError("invalid origin TLS SNI")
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
    return OriginTlsObservation(domain_ref, server_ref, sni, observed_at, handshake,
                                hostname_matches_result, chain, issuer, expiry, fingerprint)


def probe_authorized_domain_origin(port: ReadOnlyServerOriginTlsProbePort | None, *,
                                   server_ref: str,
                                   domain_ref: str) -> OriginTlsObservation:
    """Call a separate request-only host port with authorized opaque refs.

    The host remains responsible for resolving the current domain→hosting→server
    relation and binding, selecting the domain's SNI/endpoint, and revalidating
    authentication and permission. This helper does not authorize refs; callers
    must obtain them through Core. It is not connected to a worker task.
    """
    server_ref = _ref(server_ref, "server_ref")
    domain_ref = _ref(domain_ref, "domain_ref")
    probe = getattr(port, "probe_origin", None) if port is not None else None
    if not callable(probe):
        raise RuntimeError("origin TLS probe capability unavailable")
    raw = probe(server_ref=server_ref, domain_ref=domain_ref)
    return parse_origin_observation(raw, expected_server_ref=server_ref,
                                    expected_domain_ref=domain_ref)
