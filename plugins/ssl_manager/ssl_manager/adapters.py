"""Read-only Caddy and Certbot metadata adapters; no shell or private-key access."""

from __future__ import annotations

import json
import re
import hashlib
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from .models import CertificateRecord, ManagerKind, OperationalState

_DOMAIN = re.compile(r"(?=^.{1,253}$)(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_FINGERPRINT = re.compile(r"\A(?:[0-9a-fA-F]{2}:?){32}\Z")
_SECRET_KEYS = re.compile(r"(private.?key|password|secret|token|credential|authorization|pem_data)", re.I)
_MAX_CADDY_CONFIG_BYTES = 2 * 1024 * 1024
_MAX_CADDY_CONFIG_NODES = 100_000


class CertificateManagerAdapter(Protocol):
    manager: ManagerKind

    def discover(self) -> tuple[CertificateRecord, ...]: ...

    def request_issue(self, names: tuple[str, ...]) -> None:
        """Mutation is deliberately unavailable until an authorized operation port exists."""

    def request_renewal(self, lineage: str) -> None: ...


def _safe_name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    name = value.strip().rstrip(".")
    if not name or len(name) > 253 or any(ch.isspace() for ch in name):
        return None
    wildcard = name.startswith("*.")
    if "*" in (name[2:] if wildcard else name):
        return None
    try:
        ascii_name = ("*." if wildcard else "") + (name[2:] if wildcard else name).encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not _DOMAIN.fullmatch(ascii_name):
        return None
    labels = ascii_name[2:].split(".") if ascii_name.startswith("*.") else ascii_name.split(".")
    if len(labels) < 2 or any(len(label) > 63 for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return ascii_name


def _safe_fingerprint(value: object) -> str | None:
    if not isinstance(value, str) or not _FINGERPRINT.fullmatch(value):
        return None
    return value.replace(":", "").lower()


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _reject_secrets(value: object) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if _SECRET_KEYS.search(str(key)):
                raise ValueError("certificate metadata contains a forbidden secret field")
            _reject_secrets(child)
    elif isinstance(value, list):
        for child in value:
            _reject_secrets(child)


@dataclass(frozen=True, slots=True)
class CertbotAdapter:
    """Parse `certbot certificates`-style public metadata from a local fixture."""

    metadata_path: Path
    manager: ManagerKind = ManagerKind.CERTBOT

    def discover(self) -> tuple[CertificateRecord, ...]:
        raw = json.loads(self.metadata_path.read_text(encoding="utf-8"))
        _reject_secrets(raw)
        items = raw.get("certificates", []) if isinstance(raw, dict) else None
        if not isinstance(items, list):
            raise ValueError("certbot metadata must contain a certificates list")
        records: list[CertificateRecord] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            name = _safe_name(item.get("primary_name"))
            if not name:
                continue
            sans = tuple(sorted({safe for v in item.get("sans", []) if (safe := _safe_name(v))})) if isinstance(item.get("sans", []), list) else ()
            records.append(CertificateRecord(
                primary_name=name, sans=sans, manager=self.manager,
                issuer=item.get("issuer") if isinstance(item.get("issuer"), str) else None,
                issued_at=_parse_time(item.get("issued_at")),
                expires_at=_parse_time(item.get("expires_at")),
                fingerprint_sha256=_safe_fingerprint(item.get("fingerprint_sha256")),
                auto_renewal=item.get("auto_renewal") if isinstance(item.get("auto_renewal"), bool) else None,
                operational_state=OperationalState.AWAITING_DIAGNOSIS,
                ownership_confirmed=False,
                source="certbot-metadata",
                metadata=_safe_operational_metadata(item.get("metadata", {})),
            ))
        return tuple(records)

    def request_issue(self, names: tuple[str, ...]) -> None:
        raise RuntimeError("issuance requires an authorized server-operation port")

    def request_renewal(self, lineage: str) -> None:
        raise RuntimeError("renewal requires an authorized server-operation port")


@dataclass(frozen=True, slots=True)
class CaddyAdapter:
    """Extract hostnames from a Caddy JSON config fixture; never reads its storage."""

    config_path: Path
    manager: ManagerKind = ManagerKind.CADDY

    def discover(self) -> tuple[CertificateRecord, ...]:
        config = json.loads(self.config_path.read_text(encoding="utf-8"))
        return self.discover_config(config)

    @classmethod
    def discover_config(cls, config: object) -> tuple[CertificateRecord, ...]:
        """Parse a bounded Caddy admin/config snapshot supplied by an approved host port.

        This method does not fetch the admin API, inspect Caddy storage, or open
        certificate/key files. Host matchers indicate configured sites; TLS
        automation subjects identify names Caddy manages natively.
        """
        if not isinstance(config, dict):
            raise ValueError("Caddy config snapshot must be an object")
        try:
            encoded_size = len(json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise ValueError("Caddy config snapshot is not JSON-compatible") from exc
        if encoded_size > _MAX_CADDY_CONFIG_BYTES:
            raise ValueError("Caddy config snapshot exceeds size limit")
        names: set[str] = set()
        managed: set[str] = set()
        stack: list[tuple[object, int]] = [(config, 0)]
        visited = 0
        while stack:
            value, depth = stack.pop()
            visited += 1
            if visited > _MAX_CADDY_CONFIG_NODES:
                raise ValueError("Caddy config snapshot exceeds node limit")
            if depth > 64:
                raise ValueError("Caddy config snapshot exceeds nesting limit")
            if isinstance(value, dict):
                hosts = value.get("host")
                if isinstance(hosts, list):
                    names.update(safe for host in hosts if (safe := _safe_name(host)))
                stack.extend((child, depth + 1) for child in value.values() if isinstance(child, (dict, list)))
            elif isinstance(value, list):
                stack.extend((child, depth + 1) for child in value if isinstance(child, (dict, list)))
        tls = config.get("apps", {}).get("tls", {}) if isinstance(config.get("apps"), dict) else {}
        automation = tls.get("automation", {}) if isinstance(tls, dict) else {}
        policies = automation.get("policies", []) if isinstance(automation, dict) else []
        if isinstance(policies, list):
            for policy in policies:
                if not isinstance(policy, dict):
                    continue
                subjects = policy.get("subjects", [])
                if isinstance(subjects, list):
                    managed.update(safe for subject in subjects if (safe := _safe_name(subject)))
        names.update(managed)
        return tuple(CertificateRecord(
            primary_name=name, manager=ManagerKind.CADDY,
            operational_state=OperationalState.AWAITING_DIAGNOSIS,
            ownership_confirmed=False, source="caddy-config",
            auto_renewal=True if name in managed else None,
        ) for name in sorted(names))

    def request_issue(self, names: tuple[str, ...]) -> None:
        raise RuntimeError("issuance requires an authorized server-operation port")

    def request_renewal(self, lineage: str) -> None:
        raise RuntimeError("renewal requires an authorized server-operation port")


def hostname_matches(hostname: str, names: tuple[str, ...]) -> bool:
    """Match exact DNS names or one-label wildcards, case-insensitively."""
    candidate = _safe_name(hostname)
    if not candidate or candidate.startswith("*."):
        return False
    candidate = candidate.lower()
    for raw in names:
        name = _safe_name(raw)
        if not name:
            continue
        name = name.lower()
        if name == candidate:
            return True
        if name.startswith("*."):
            suffix = name[1:]
            if candidate.endswith(suffix) and candidate.count(".") == name.count("."):
                return True
    return False


def parse_public_certificate_pem(pem_bytes: bytes, *, source: str,
                                  parser, manager: ManagerKind = ManagerKind.UNKNOWN) -> CertificateRecord:
    """Parse an explicitly supplied certificate PEM; reject private-key PEMs.

    The caller must supply an authorized, bounded certificate-only blob. This
    function never opens paths or attempts to discover neighbouring files.
    """
    if not isinstance(pem_bytes, bytes) or not 1 <= len(pem_bytes) <= 128 * 1024:
        raise ValueError("certificate PEM must be between 1 byte and 128 KiB")
    if b"PRIVATE KEY" in pem_bytes or pem_bytes.count(b"-----BEGIN CERTIFICATE-----") != 1:
        raise ValueError("input must contain certificate material only")
    try:
        decoded = ssl.PEM_cert_to_DER_cert(pem_bytes.decode("ascii"))
        der = bytes.fromhex(decoded) if isinstance(decoded, str) else bytes(decoded)
    except (ValueError, UnicodeDecodeError, ssl.SSLError) as exc:
        raise ValueError("invalid X.509 certificate PEM") from exc
    if not callable(parser):
        raise TypeError("an approved in-memory X.509 parser is required")
    parsed = parser(der)
    if not isinstance(parsed, dict):
        raise ValueError("X.509 parser returned invalid metadata")
    sans = tuple(sorted({value.lower().rstrip(".") for kind, value in parsed.get("subjectAltName", ()) if kind == "DNS"}))
    common_names = [value for group in parsed.get("subject", ()) for key, value in group if key == "commonName"]
    primary = sans[0] if sans else (_safe_name(common_names[0]) if common_names else None)
    if not primary:
        raise ValueError("certificate does not contain a DNS name")
    not_before = parsed.get("notBefore")
    not_after = parsed.get("notAfter")
    issuer = " / ".join(str(value) for group in parsed.get("issuer", ()) for _key, value in group)
    return CertificateRecord(
        primary_name=primary, sans=sans, manager=manager, issuer=issuer or None,
        issued_at=datetime.fromtimestamp(ssl.cert_time_to_seconds(not_before), timezone.utc) if not_before else None,
        expires_at=datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc) if not_after else None,
        fingerprint_sha256=hashlib.sha256(der).hexdigest(),
        ownership_confirmed=False, source=source,
    )


def _safe_operational_metadata(value: object) -> dict[str, object]:
    """Keep only known non-secret renewal metadata from a Certbot snapshot."""
    if not isinstance(value, dict):
        return {}
    allowed = {"authenticator", "installer", "challenge", "renewal_timer_active", "deploy_hook_validated"}
    result: dict[str, object] = {}
    for key in allowed:
        item = value.get(key)
        if key == "renewal_timer_active" or key == "deploy_hook_validated":
            if isinstance(item, bool):
                result[key] = item
        elif isinstance(item, str):
            result[key] = item[:100]
    return result
