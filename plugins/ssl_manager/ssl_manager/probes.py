"""Public TLS observation using the platform trust store and bounded sockets."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
from datetime import datetime, timezone

from .models import CertificateRecord, Diagnostic, Observation, Severity
from .adapters import _safe_name


def probe_public_tls(hostname: str, *, timeout_seconds: float = 4.0, port: int = 443) -> Observation:
    """Observe the certificate presented publicly; never disables TLS validation."""
    if not 0 < timeout_seconds <= 10:
        raise ValueError("timeout_seconds must be between 0 and 10")
    if not 1 <= port <= 65535:
        raise ValueError("port is outside the TCP port range")
    if not _safe_name(hostname) or hostname.startswith("*."):
        raise ValueError("hostname must be a valid public DNS name")
    # A public-certificate probe must not become an SSRF path into private,
    # loopback, link-local or reserved address space. Check every resolved IP
    # and reject the entire result when any answer is non-public.
    try:
        resolved = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        addresses = {item[4][0].split("%", 1)[0] for item in resolved}
    except (OSError, socket.gaierror):
        addresses = set()
    def is_public(address: str) -> bool:
        parsed = ipaddress.ip_address(address)
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
            parsed = parsed.ipv4_mapped
        return parsed.is_global

    if not addresses or any(not is_public(address) for address in addresses):
        diagnostic = Diagnostic(
            code="TLS_PROBE_TARGET_NOT_PUBLIC", severity=Severity.ERROR,
            technical_description="The hostname did not resolve exclusively to globally routable addresses.",
            customer_description="A verificação pública não pode ser executada para este destino DNS.",
            evidence={"resolved_address_count": len(addresses)},
            recommendation="Confirme que o domínio público aponta para endereços acessíveis na Internet.",
            retry_automatically=False,
            conclusive=bool(addresses),
        )
        return Observation(hostname=hostname, source="public", certificate=None,
                           observed_at=datetime.now(timezone.utc), diagnostics=(diagnostic,))
    context = ssl.create_default_context()
    observed_at = datetime.now(timezone.utc)
    try:
        family, socktype, proto, _canonname, sockaddr = next(
            row for row in resolved if row[4][0].split("%", 1)[0] == sorted(addresses)[0]
        )
        raw_socket = socket.socket(family, socktype, proto)
        raw_socket.settimeout(timeout_seconds)
        raw_socket.connect(sockaddr)
        with raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
                peer_der = tls_socket.getpeercert(binary_form=True)
                peer = tls_socket.getpeercert()
                cipher = tls_socket.cipher()
                protocol = tls_socket.version()
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        # Exception details can contain addresses or transport internals. Return a
        # stable category only; never include raw exception text in client output.
        diagnostic = Diagnostic(
            code="TLS_PUBLIC_PROBE_FAILED",
            severity=Severity.ERROR,
            technical_description="The public TLS handshake or certificate verification failed.",
            customer_description="Não foi possível validar o certificado HTTPS apresentado publicamente.",
            evidence={"exception_type": type(exc).__name__},
            recommendation="Confirme DNS, disponibilidade HTTPS e a cadeia de confiança apresentada.",
            retry_automatically=True,
            conclusive=False,
        )
        return Observation(hostname=hostname, source="public", certificate=None,
                           observed_at=observed_at, diagnostics=(diagnostic,))

    names: set[str] = set()
    for kind, value in peer.get("subjectAltName", ()):
        if kind == "DNS":
            names.add(value.lower().rstrip("."))
    primary = sorted(names)[0] if names else hostname.lower().rstrip(".")
    not_after = peer.get("notAfter")
    expires_at = None
    if not_after:
        expires_at = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
    record = CertificateRecord(
        primary_name=primary,
        sans=tuple(sorted(names)),
        issuer=" / ".join(str(value) for group in peer.get("issuer", ()) for value in group),
        expires_at=expires_at,
        fingerprint_sha256=hashlib.sha256(peer_der).hexdigest(),
        chain_trusted=True,
        last_checked_at=observed_at,
        ownership_confirmed=False,
        source="public-tls",
        metadata={"tls_version": protocol or "unknown", "cipher": cipher[0] if cipher else "unknown"},
    )
    return Observation(hostname=hostname, source="public", certificate=record,
                       observed_at=observed_at)
