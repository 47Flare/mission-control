"""Stable diagnostic codes and conservative lifecycle decisions."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
from collections.abc import Mapping
from typing import Protocol

from .models import (
    CertificateRecord,
    Diagnostic,
    DomainEligibility,
    OperationalState,
    Severity,
)


@dataclass(frozen=True, slots=True)
class DnsSnapshot:
    queried: bool = False
    resolution_error: str | None = None
    a_records: tuple[str, ...] = ()
    aaaa_records: tuple[str, ...] = ()
    cname_chain: tuple[str, ...] = ()
    cname_valid: bool | None = None
    caa_authorized: bool | None = None
    dnssec_valid: bool | None = None
    propagated: bool | None = None
    proxy_provider: str | None = None
    expected_addresses: tuple[str, ...] = ()
    cname_loop: bool = False
    caa_records: tuple[tuple[str, str], ...] = ()
    dnssec_evidence: str | None = None


class AuthorizedDnsProvider(Protocol):
    """Host-approved DNS read capability; never accepts DNS writes."""

    def inspect_dns(self, *, hostname: str, ca_issuer: str | None = None) -> Mapping[str, object]: ...


def resolve_dns_snapshot_authorized(hostname: str, provider: AuthorizedDnsProvider, *,
                                   ca_issuer: str | None = None) -> DnsSnapshot:
    """Build a bounded DNS snapshot from a host-approved resolver capability.

    Provider output is evidence, not authority for account ownership. The port
    must be explicitly approved by the host and perform read-only DNS queries.
    A provider must return a qualified DNSSEC state (secure, insecure, bogus,
    indeterminate, or unsupported). Merely observing DNSKEY/RRSIG records or
    seeing AD=false is not enough to claim a broken chain.
    """
    from .adapters import _safe_name

    name = _safe_name(hostname)
    if not name or name.startswith("*."):
        raise ValueError("hostname must be a valid DNS name")
    if not callable(getattr(provider, "inspect_dns", None)):
        raise TypeError("authorized DNS provider is required")
    raw = provider.inspect_dns(hostname=name, ca_issuer=ca_issuer)
    if not isinstance(raw, Mapping):
        raise ValueError("DNS provider returned invalid evidence")

    def names(field: str, maximum: int = 32) -> tuple[str, ...]:
        values = raw.get(field, ())
        if not isinstance(values, (tuple, list)) or len(values) > maximum:
            raise ValueError("DNS provider returned invalid record set")
        result = []
        for value in values:
            safe = _safe_name(value)
            if not safe or safe.startswith("*."):
                raise ValueError("DNS provider returned an invalid DNS name")
            result.append(safe)
        return tuple(dict.fromkeys(result))

    def addresses(field: str, version: int, maximum: int = 32) -> tuple[str, ...]:
        values = raw.get(field, ())
        if not isinstance(values, (tuple, list)) or len(values) > maximum:
            raise ValueError("DNS provider returned invalid address set")
        result = set()
        for value in values:
            try:
                parsed = ipaddress.ip_address(value)
            except (ValueError, TypeError) as exc:
                raise ValueError("DNS provider returned an invalid address") from exc
            if parsed.version != version or parsed.is_unspecified or parsed.is_multicast:
                raise ValueError("DNS provider returned an invalid address")
            result.add(parsed.compressed)
        return tuple(sorted(result))

    chain = names("cname_chain", maximum=16)
    loop_value = raw.get("cname_loop", False)
    if type(loop_value) is not bool:
        raise ValueError("DNS provider returned invalid CNAME loop result")
    cname_loop = loop_value
    if len(set(chain)) != len(chain):
        cname_loop = True
    caa_raw = raw.get("caa_records", ())
    if not isinstance(caa_raw, (tuple, list)) or len(caa_raw) > 32:
        raise ValueError("DNS provider returned invalid CAA records")
    caa_records: list[tuple[str, str]] = []
    for item in caa_raw:
        if not isinstance(item, Mapping):
            raise ValueError("DNS provider returned invalid CAA record")
        tag, value = item.get("tag"), item.get("value")
        if not isinstance(tag, str) or tag.lower() not in {"issue", "issuewild", "iodef"}:
            raise ValueError("DNS provider returned invalid CAA tag")
        if not isinstance(value, str) or len(value) > 255 or any(ch in value for ch in "\r\n\x00"):
            raise ValueError("DNS provider returned invalid CAA value")
        caa_records.append((tag.lower(), value.strip().lower()))
    caa_authorized = raw.get("caa_authorized")
    if caa_authorized is not None and type(caa_authorized) is not bool:
        raise ValueError("DNS provider returned invalid CAA decision")
    # The resolver, which knows wildcard semantics and CAA inheritance, must
    # provide the effective authorization decision; the plugin retains the
    # raw bounded records as evidence and does not approximate RFC evaluation.
    dnssec_valid = raw.get("dnssec_valid")
    if dnssec_valid is not None and type(dnssec_valid) is not bool:
        raise ValueError("DNS provider returned invalid DNSSEC decision")
    dnssec_evidence = raw.get("dnssec_evidence")
    dnssec_states = {"secure", "validated", "insecure", "bogus", "indeterminate", "unsupported"}
    dnssec_evidence = dnssec_evidence.lower() if isinstance(dnssec_evidence, str) else None
    if dnssec_evidence not in dnssec_states:
        dnssec_evidence = None
    if dnssec_evidence in {"secure", "validated"}:
        dnssec_valid = True
    elif dnssec_evidence in {"insecure", "bogus", "indeterminate", "unsupported"}:
        # Only "bogus" is a proven validation failure. False without a
        # qualified status (for example AD=false) is not enough to diagnose.
        dnssec_valid = False if dnssec_evidence == "bogus" else None
    elif dnssec_valid is False:
        dnssec_valid = None
    propagated = raw.get("propagated")
    if propagated is not None and type(propagated) is not bool:
        raise ValueError("DNS provider returned invalid propagation result")
    proxy = raw.get("proxy_provider")
    if proxy is not None and (not isinstance(proxy, str) or len(proxy) > 80):
        raise ValueError("DNS provider returned invalid proxy classification")
    error = raw.get("resolution_error")
    if error is not None:
        error = error.upper() if isinstance(error, str) else "PROVIDER_ERROR"
        if error not in {"NXDOMAIN", "SERVFAIL", "TIMEOUT", "REFUSED", "PROVIDER_ERROR"}:
            error = "PROVIDER_ERROR"
    expected = addresses("expected_addresses", 4) + addresses("expected_ipv6_addresses", 6)
    cname_valid = raw.get("cname_valid")
    if cname_valid is not None and type(cname_valid) is not bool:
        cname_valid = None
    return DnsSnapshot(
        queried=True, resolution_error=error,
        a_records=addresses("a_records", 4), aaaa_records=addresses("aaaa_records", 6),
        cname_chain=chain, cname_valid=cname_valid,
        caa_authorized=caa_authorized, dnssec_valid=dnssec_valid,
        propagated=propagated, proxy_provider=proxy, expected_addresses=expected,
        cname_loop=cname_loop, caa_records=tuple(caa_records),
        dnssec_evidence=dnssec_evidence,
    )


def eligibility_state(*, active_hosting: bool, authorized_server: bool) -> OperationalState:
    if not active_hosting or not authorized_server:
        return OperationalState.AWAITING_HOSTING
    return OperationalState.AWAITING_DIAGNOSIS


def diagnose_dns(snapshot: DnsSnapshot) -> tuple[Diagnostic, ...]:
    """Classify only evidence supplied by an authorized DNS resolver."""
    results: list[Diagnostic] = []
    if snapshot.resolution_error:
        results.append(Diagnostic(
            code="DNS_RESOLUTION_FAILED", severity=Severity.ERROR,
            technical_description="The configured resolver reported a DNS lookup failure.",
            customer_description="Não foi possível resolver o domínio através do DNS.",
            evidence={"resolver_error": snapshot.resolution_error[:80]},
            recommendation="Confirme se o domínio existe e se os servidores DNS respondem.",
            retry_automatically=True,
        ))
    elif snapshot.queried and snapshot.propagated is not False and not snapshot.a_records and not snapshot.aaaa_records and not snapshot.cname_chain:
        results.append(Diagnostic(
            code="DNS_NO_RECORDS", severity=Severity.ERROR,
            technical_description="The resolver returned no A, AAAA, or CNAME data.",
            customer_description="O domínio ainda não resolve para um destino.",
            evidence={"a_count": 0, "aaaa_count": 0, "cname_count": 0},
            recommendation="Confirme os registos DNS e aguarde a propagação.",
            retry_automatically=True,
        ))
    elif snapshot.cname_chain and snapshot.cname_valid is False:
        results.append(Diagnostic(
            code="DNS_CNAME_INVALID", severity=Severity.ERROR,
            technical_description="The observed CNAME chain is invalid.",
            customer_description="A cadeia de encaminhamento DNS do domínio é inválida.",
            evidence={"cname_chain": list(snapshot.cname_chain)},
            recommendation="Corrija a cadeia CNAME no fornecedor DNS.",
            retry_automatically=True,
        ))
    if snapshot.cname_loop:
        results.append(Diagnostic(
            code="DNS_CNAME_LOOP", severity=Severity.ERROR,
            technical_description="The observed CNAME chain contains a loop.",
            customer_description="A cadeia DNS do domínio contém um ciclo de encaminhamento.",
            evidence={"cname_count": len(snapshot.cname_chain)},
            recommendation="Remova o ciclo e aponte a cadeia CNAME para um destino final.",
            retry_automatically=True,
        ))
    elif snapshot.expected_addresses:
        observed = set(snapshot.a_records) | set(snapshot.aaaa_records)
        expected = set(snapshot.expected_addresses)
        unexpected = observed - expected
        # A known CDN/proxy intentionally answers with edge addresses instead
        # of the hosting origin. Do not treat that topology as a bad origin A/AAAA.
        if observed and unexpected and not snapshot.proxy_provider:
            results.append(Diagnostic(
                code="DNS_ADDRESS_MISMATCH", severity=Severity.ERROR,
                technical_description="Resolved addresses do not match the authorized hosting target.",
                customer_description="O domínio aponta para um destino diferente do alojamento configurado.",
                evidence={"observed_count": len(observed), "unexpected_count": len(unexpected),
                          "expected_count": len(expected)},
                recommendation="Confirme os registos A/AAAA com o responsável pelo domínio.",
                retry_automatically=True,
            ))
    if snapshot.caa_authorized is False:
        results.append(Diagnostic(
            code="ACME_CAA_BLOCKED", severity=Severity.ERROR,
            technical_description="Observed CAA policy does not authorize the configured issuer.",
            customer_description="A política CAA do domínio não permite a autoridade de certificados configurada.",
            evidence={"caa_authorized": False},
            recommendation="Atualize CAA para autorizar a autoridade aprovada.",
            retry_automatically=True,
        ))
    if snapshot.dnssec_evidence == "bogus":
        results.append(Diagnostic(
            code="DNSSEC_INVALID", severity=Severity.ERROR,
            technical_description="The DNSSEC validation result is invalid.",
            customer_description="A validação DNSSEC do domínio falhou.",
            evidence={"dnssec_valid": False, "dnssec_evidence": "bogus"},
            recommendation="Peça ao fornecedor DNS para corrigir DNSSEC.",
            retry_automatically=True,
        ))
    elif snapshot.dnssec_evidence == "insecure":
        results.append(Diagnostic(
            code="DNSSEC_UNSIGNED", severity=Severity.INFO,
            technical_description="The validating resolver found no DNSSEC chain for this name.",
            customer_description="O domínio não tem uma cadeia DNSSEC validada.",
            evidence={"dnssec_evidence": "insecure"},
            recommendation="Ative DNSSEC se a política do domínio o exigir.",
            retry_automatically=False,
        ))
    if snapshot.propagated is False:
        results.append(Diagnostic(
            code="DNS_PROPAGATING", severity=Severity.INFO,
            technical_description="The supplied resolver evidence indicates propagation is incomplete.",
            customer_description="As alterações DNS ainda podem estar em propagação.",
            evidence={"propagated": False},
            recommendation="Aguarde a propagação e volte a verificar.",
            retry_automatically=True,
        ))
    # A proxy, including Cloudflare, is topology information and is not itself an error.
    return tuple(results)


def resolve_dns_snapshot(hostname: str, *, timeout_seconds: float = 3.0) -> DnsSnapshot:
    """Resolve A/AAAA/CNAME via the system resolver; CAA/DNSSEC stay unknown.

    This function performs DNS only, never connects to any returned endpoint.
    A production DNSSEC-aware resolver should replace this provider through a
    typed port once Atlas approves that capability.
    """
    from .adapters import _safe_name

    name = _safe_name(hostname)
    if not name or name.startswith("*."):
        raise ValueError("hostname must be a valid DNS name")
    if not 0 < timeout_seconds <= 5:
        raise ValueError("timeout_seconds must be between 0 and 5")
    import threading

    # getaddrinfo can block inside platform resolver APIs; isolate it on a
    # daemon thread and bound how long this caller waits.
    result: dict[str, object] = {}
    def lookup() -> None:
        try:
            rows = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
            result["rows"] = rows
        except OSError as exc:
            result["error"] = type(exc).__name__

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(timeout_seconds)
    if worker.is_alive():
        return DnsSnapshot(queried=True, resolution_error="TIMEOUT", propagated=None)
    if "error" in result:
        return DnsSnapshot(queried=True, resolution_error=str(result["error"]), propagated=None)
    records: set[str] = set()
    a: set[str] = set()
    aaaa: set[str] = set()
    for row in result.get("rows", ()):
        address = row[4][0]
        parsed = ipaddress.ip_address(address)
        records.add(address)
        (a if parsed.version == 4 else aaaa).add(address)
    return DnsSnapshot(
        queried=True, a_records=tuple(sorted(a)), aaaa_records=tuple(sorted(aaaa)),
        propagated=bool(records), cname_valid=None, caa_authorized=None, dnssec_valid=None,
    )


def certificate_diagnostics(record: CertificateRecord, *, expected_hostname: str | None = None) -> tuple[Diagnostic, ...]:
    results: list[Diagnostic] = []
    if expected_hostname:
        from .adapters import hostname_matches
        if not hostname_matches(expected_hostname, (record.primary_name, *record.sans)):
            results.append(Diagnostic(
                code="TLS_HOSTNAME_MISMATCH", severity=Severity.ERROR,
                technical_description="The certificate name set does not include the expected hostname.",
                customer_description="O certificado não corresponde ao nome deste domínio.",
                evidence={"expected_hostname": expected_hostname, "matched": False},
                expected=expected_hostname,
                recommendation="Emita ou instale um certificado que cubra este nome.",
                retry_automatically=False,
            ))
    if record.expires_at is None:
        results.append(Diagnostic(
            code="TLS_EXPIRY_UNKNOWN", severity=Severity.WARNING,
            technical_description="The certificate validity end date was not available.",
            customer_description="Não foi possível confirmar a validade temporal do certificado.",
            evidence={"expires_at_available": False}, conclusive=False,
        ))
    remaining = record.days_remaining
    if remaining is not None and remaining < 0:
        results.append(Diagnostic(
            code="TLS_CERTIFICATE_EXPIRED", severity=Severity.CRITICAL,
            technical_description="The observed certificate has expired.",
            customer_description="O certificado SSL/TLS expirou.",
            evidence={"days_remaining": remaining},
            recommendation="Verifique a renovação nativa e a aplicação do certificado.",
            retry_automatically=True,
        ))
    elif remaining is not None and any(remaining <= threshold for threshold in (30, 14, 7, 3, 1)):
        threshold = next(value for value in (1, 3, 7, 14, 30) if remaining <= value)
        results.append(Diagnostic(
            code=f"TLS_EXPIRY_T{threshold}", severity=Severity.WARNING,
            technical_description=f"The observed certificate is within the {threshold}-day alert threshold.",
            customer_description="O certificado SSL/TLS aproxima-se da validade final.",
            evidence={"days_remaining": remaining, "threshold_days": threshold},
            recommendation="Confirme que a renovação automática está funcional.",
            retry_automatically=False,
        ))
    if record.chain_trusted is False:
        results.append(Diagnostic(
            code="TLS_CHAIN_UNTRUSTED", severity=Severity.ERROR,
            technical_description="The certificate chain validation failed.",
            customer_description="A cadeia de confiança do certificado é inválida.",
            evidence={"chain_trusted": False},
            recommendation="Instale a cadeia completa fornecida pela autoridade certificadora.",
            retry_automatically=False,
        ))
    elif record.chain_trusted is None:
        results.append(Diagnostic(
            code="TLS_CHAIN_UNVERIFIED", severity=Severity.INFO,
            technical_description="No trust-chain validation result was supplied.",
            customer_description="A cadeia de confiança ainda não foi validada.",
            evidence={"chain_trusted": None}, conclusive=False,
        ))
    return tuple(results)


def compare_public_and_expected(public_record: CertificateRecord | None, *, expected_fingerprint: str | None,
                                expected_names: tuple[str, ...] = ()) -> tuple[Diagnostic, ...]:
    """Report a public certificate that differs from the expected service."""
    if public_record is None:
        return (Diagnostic(
            code="TLS_PUBLIC_CERTIFICATE_MISSING", severity=Severity.ERROR,
            technical_description="No certificate was obtained from the public endpoint.",
            customer_description="O endpoint público não apresentou um certificado verificável.",
            evidence={"certificate_observed": False}, retry_automatically=True, conclusive=False,
        ),)
    results: list[Diagnostic] = []
    if expected_fingerprint and public_record.fingerprint_sha256 != expected_fingerprint:
        results.append(Diagnostic(
            code="TLS_PUBLIC_CERTIFICATE_MISMATCH", severity=Severity.WARNING,
            technical_description="The public endpoint fingerprint differs from the expected certificate.",
            customer_description="O certificado público é diferente do certificado esperado para este serviço.",
            evidence={"fingerprint_matches": False, "source": public_record.source},
            expected="expected service certificate", retry_automatically=False,
        ))
    if expected_names:
        from .adapters import hostname_matches
        if not any(hostname_matches(name, (public_record.primary_name, *public_record.sans)) for name in expected_names):
            results.append(Diagnostic(
                code="TLS_PUBLIC_SERVICE_MISMATCH", severity=Severity.ERROR,
                technical_description="The public endpoint certificate does not match any expected service hostname.",
                customer_description="O endpoint público está a apresentar um certificado de outro serviço.",
                evidence={"expected_name_count": len(expected_names), "source": public_record.source},
                retry_automatically=False,
            ))
    return tuple(results)


def diagnose_management_conflict(managers: set[str], *, public_name: str) -> Diagnostic | None:
    active = sorted({value.strip().lower() for value in managers if value and value.strip()})
    if len(active) <= 1:
        return None
    return Diagnostic(
        code="TLS_MANAGER_CONFLICT", severity=Severity.ERROR,
        technical_description="More than one certificate manager claims responsibility for the same name.",
        customer_description="Há mais de um gestor configurado para tratar o certificado deste domínio.",
        evidence={"manager_count": len(active), "domain": public_name},
        recommendation="Defina um único gestor responsável antes de solicitar operações.",
        retry_automatically=False,
    )


def issuance_readiness(dns: DnsSnapshot, *, manager: str | None,
                       validation_method: str | None,
                       authorized_dns_adapter: bool = False,
                       managers_observed: set[str] | None = None) -> tuple[bool, tuple[Diagnostic, ...]]:
    """Preflight only; never requests issuance or modifies DNS/proxy records."""
    diagnostics = list(diagnose_dns(dns))
    conflict = diagnose_management_conflict(managers_observed or set(), public_name="")
    if conflict:
        diagnostics.append(conflict)
    if not manager:
        diagnostics.append(Diagnostic(
            code="TLS_MANAGER_UNKNOWN", severity=Severity.ERROR,
            technical_description="No supported certificate manager is associated with the target service.",
            customer_description="Não foi identificado um gestor SSL compatível para o alojamento.",
            evidence={"manager_identified": False}, retry_automatically=False,
        ))
    if validation_method == "dns-01" and not authorized_dns_adapter:
        diagnostics.append(Diagnostic(
            code="ACME_DNS_ADAPTER_UNAVAILABLE", severity=Severity.ERROR,
            technical_description="DNS-01 was selected but no authorized DNS adapter is available.",
            customer_description="A validação DNS escolhida não tem integração DNS autorizada.",
            evidence={"validation_method": "dns-01", "adapter_available": False},
            recommendation="Configure uma integração DNS autorizada; o sistema não altera registos por si.",
            retry_automatically=False,
        ))
    if dns.proxy_provider and validation_method in {"http-01", "tls-alpn-01"}:
        diagnostics.append(Diagnostic(
            code="ACME_PROXY_PATH_UNVERIFIED", severity=Severity.INFO,
            technical_description="A reverse proxy is present; challenge reachability was not tested.",
            customer_description="Foi detetada uma CDN/proxy, mas ainda não foi confirmada a passagem da validação ACME.",
            evidence={"proxy_provider": dns.proxy_provider, "validation_method": validation_method},
            recommendation="Verifique a rota do desafio antes de iniciar a emissão.",
            retry_automatically=False, conclusive=False,
        ))
    blocked_codes = {"DNS_RESOLUTION_FAILED", "DNS_NO_RECORDS", "DNS_ADDRESS_MISMATCH",
                     "DNS_CNAME_INVALID", "DNS_CNAME_LOOP", "ACME_CAA_BLOCKED", "DNSSEC_INVALID",
                     "TLS_MANAGER_UNKNOWN", "TLS_MANAGER_CONFLICT", "ACME_DNS_ADAPTER_UNAVAILABLE"}
    ready = manager is not None and not any(item.code in blocked_codes for item in diagnostics)
    return ready, tuple(diagnostics)


_ACME_FAILURES = {
    "http-01": ("ACME_HTTP01_FAILED", "HTTP-01 validation could not be confirmed.",
                "A validação HTTP-01 não foi confirmada.", "Confirme DNS e acesso HTTP à rota de desafio."),
    "dns-01": ("ACME_DNS01_FAILED", "DNS-01 challenge evidence was not observed.",
               "O desafio DNS-01 não foi observado.", "Confirme a integração DNS autorizada e a propagação TXT."),
    "tls-alpn-01": ("ACME_TLSALPN01_FAILED", "TLS-ALPN-01 challenge was not confirmed on the endpoint.",
                    "O desafio TLS-ALPN-01 não foi confirmado no endpoint.", "Confirme acesso TLS-ALPN à origem e o encaminhamento da CDN."),
    "rate-limit": ("ACME_RATE_LIMITED", "The ACME authority reported a rate limit.",
                   "A autoridade ACME aplicou um limite temporário de emissões.", "Aguarde o período indicado pela autoridade antes de tentar novamente."),
    "virtual-host": ("TLS_VHOST_MISCONFIGURED", "The hosting virtual host does not match the requested name.",
                     "A configuração do alojamento não reconhece este domínio.", "Confirme o domínio no serviço de alojamento antes da emissão."),
    "permission": ("SERVER_PERMISSION_DENIED", "The authorized server operation was denied.",
                   "O servidor recusou a operação SSL autorizada.", "Peça ao administrador do serviço para rever as permissões do adaptador."),
    "communication": ("SERVER_COMMUNICATION_FAILED", "The authorized server could not be reached.",
                      "Não foi possível comunicar com o servidor de alojamento.", "Verifique a ligação autorizada e volte a tentar mais tarde."),
    "not-applied": ("TLS_CERTIFICATE_NOT_APPLIED", "A certificate operation completed but the expected certificate was not served.",
                    "O certificado foi emitido, mas ainda não está aplicado ao serviço.", "Confirme o reload/deploy hook nativo e volte a verificar o certificado servido."),
    "auth": ("ACME_AUTHORIZATION_FAILED", "The ACME challenge authorization failed.",
             "A autoridade ACME não autorizou o domínio.", "Reveja os detalhes de validação DNS/HTTP antes de nova tentativa."),
}


def diagnose_acme_failure(category: str | None, *, evidence_code: str | None = None,
                          safe_evidence: dict[str, str | int | bool] | None = None) -> Diagnostic:
    """Map a bounded failure category to stable, user-safe language.

    Never accept raw tool output here. Callers pass only enumerated category and
    allowlisted scalar evidence that has already been redacted.
    """
    definition = _ACME_FAILURES.get(category or "")
    if definition is None:
        return Diagnostic(
            code="ACME_FAILURE_INCONCLUSIVE", severity=Severity.ERROR,
            technical_description="The ACME operation failed, but available evidence does not identify a confirmed cause.",
            customer_description="A operação ACME falhou, mas o diagnóstico não permite confirmar a causa.",
            evidence={"cause_confirmed": False},
            recommendation="Consulte o registo técnico sanitizado e tente novamente após verificar o serviço.",
            retry_automatically=True, conclusive=False,
        )
    code, technical, customer, recommendation = definition
    evidence: dict[str, str | int | bool] = {"cause_confirmed": True}
    if evidence_code and evidence_code.replace("_", "").isalnum() and evidence_code.upper() == evidence_code:
        evidence["provider_code"] = evidence_code[:60]
    for key, value in (safe_evidence or {}).items():
        if key in {"challenge_type", "attempt", "http_status", "retry_after_seconds", "manager"} and isinstance(value, (str, int, bool)):
            evidence[key] = value if not isinstance(value, str) else value[:80]
    retryable = category not in {"virtual-host", "permission", "auth", "not-applied", "rate-limit"}
    severity = Severity.WARNING if category == "rate-limit" else Severity.ERROR
    return Diagnostic(code=code, severity=severity, technical_description=technical,
                      customer_description=customer, evidence=evidence,
                      recommendation=recommendation, retry_automatically=retryable)
