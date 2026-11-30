"""Host-owned, bounded DNS lookups for explicitly approved plugins.

The resolver only performs bounded public DNS lookups through the host's
configured DNS resolvers. It never connects to returned addresses. Importing
or composing this capability performs no network activity.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Any


_ALLOWED_TYPES = frozenset({"A", "AAAA", "CAA", "CNAME", "MX", "TXT"})
_AD_FLAG = 0x0020
_DO_FLAG = 0x8000
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")
_SPECIAL_SUFFIXES = frozenset({
    "localhost", "local", "test", "example", "invalid", "onion",
    "internal", "intranet", "home.arpa", "arpa",
})


class DNSResolverError(RuntimeError):
    """A sanitized DNS lookup failure safe for a plugin boundary."""

    def __init__(self, code: str = "dns_lookup_unavailable"):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class DNSRecord:
    """One normalized DNS answer record."""

    record_type: str
    value: str


@dataclass(frozen=True)
class DNSResolution:
    """Bounded structured result returned by :meth:`DNSResolver.query`."""

    query_name: str
    record_type: str
    canonical_name: str
    records: tuple[DNSRecord, ...]
    ttl_seconds: int | None
    status: str = "answer"
    dnssec_state: str = "not_requested"


@dataclass(frozen=True)
class CAAPolicyResolution:
    """CAA at a name or its closest ancestor that publishes CAA records."""

    query_name: str
    effective_name: str | None
    records: tuple[DNSRecord, ...]
    checked_names: tuple[str, ...]
    dnssec_state: str
    search_complete: bool


class DNSResolver:
    """Read-only DNS capability; no arbitrary resolver or network targets.

    ``backend`` is an internal seam for deterministic tests. Production callers
    should use the default dnspython resolver configured by the host OS.
    """

    def __init__(self, *, timeout_seconds: float = 2.0,
                 max_records: int = 32, max_response_bytes: int = 8192,
                 backend: Any = None, trust_ad: bool = False):
        if (type(timeout_seconds) not in (int, float)
                or not 0 < timeout_seconds <= 10):
            raise ValueError("dns_timeout_invalid")
        if type(max_records) is not int or not 1 <= max_records <= 128:
            raise ValueError("dns_record_limit_invalid")
        if (type(max_response_bytes) is not int
                or not 256 <= max_response_bytes <= 65536):
            raise ValueError("dns_response_limit_invalid")
        if type(trust_ad) is not bool:
            raise ValueError("dns_trust_ad_invalid")
        self._timeout = float(timeout_seconds)
        self._max_records = max_records
        self._max_response_bytes = max_response_bytes
        self._backend = backend
        self._trust_ad = trust_ad

    def resolve(self, name: str, record_type: str) -> list[str]:
        """Compatibility method used by plugins: return bounded RDATA strings."""
        return [item.value for item in self.query(name, record_type).records]

    def query(self, name: str, record_type: str, *, include_dnssec: bool = False) -> DNSResolution:
        """Resolve a public DNS name with strict type, name and size limits."""
        qname = _normalize_name(name)
        qtype = record_type.upper() if isinstance(record_type, str) else ""
        if qtype not in _ALLOWED_TYPES:
            raise DNSResolverError("dns_record_type_not_allowed")
        if type(include_dnssec) is not bool:
            raise DNSResolverError("dns_dnssec_flag_invalid")

        resolver = self._backend or self._configured_resolver(include_dnssec=include_dnssec)
        try:
            answer = resolver.resolve(
                qname + ".", qtype, search=False,
                lifetime=self._timeout, raise_on_no_answer=False,
            )
        except Exception as exc:
            # Do not leak resolver endpoints, local search domains, or wire
            # details through plugin errors.
            code = "dns_lookup_unavailable"
            try:
                import dns.resolver
                if isinstance(exc, dns.resolver.NXDOMAIN):
                    code = "dns_name_not_found"
                elif isinstance(exc, dns.resolver.NoNameservers):
                    code = "dns_resolver_unavailable"
                elif isinstance(exc, dns.exception.Timeout):
                    code = "dns_lookup_timeout"
            except ImportError:
                pass
            raise DNSResolverError(code) from None

        rrset = getattr(answer, "rrset", None)
        dnssec_state = _dnssec_state(answer, include_dnssec, self._trust_ad)
        if rrset is None:
            canonical = _canonical_name(answer, qname)
            return DNSResolution(qname, qtype, canonical, (), None, "no_data", dnssec_state)

        values = []
        total_bytes = 0
        try:
            iterator = iter(rrset)
            for rdata in iterator:
                value = rdata.to_text()
                if not isinstance(value, str):
                    raise DNSResolverError("dns_response_invalid")
                encoded_size = len(value.encode("utf-8", "strict"))
                if (len(values) >= self._max_records
                        or total_bytes + encoded_size > self._max_response_bytes):
                    raise DNSResolverError("dns_response_limit_exceeded")
                values.append(value)
                total_bytes += encoded_size
        except DNSResolverError:
            raise
        except Exception:
            raise DNSResolverError("dns_response_invalid") from None

        canonical = _canonical_name(answer, qname)
        ttl = getattr(rrset, "ttl", None)
        if type(ttl) is not int or ttl < 0:
            ttl = None
        return DNSResolution(
            qname, qtype, canonical,
            tuple(DNSRecord(qtype, value) for value in values), ttl, "answer", dnssec_state,
        )

    def query_caa_policy(self, name: str, *, include_dnssec: bool = True,
                         max_ancestors: int = 8) -> CAAPolicyResolution:
        """Resolve effective CAA by walking the name and its public ancestors.

        The closest name with CAA records supplies the effective policy. Missing
        records are not treated as DNS failures. DNSSEC is only called secure
        when the configured recursive resolver sets AD; AD=false remains
        indeterminate because this adapter does not perform local chain crypto.
        """
        normalized = _normalize_name(name)
        if type(include_dnssec) is not bool:
            raise DNSResolverError("dns_dnssec_flag_invalid")
        if type(max_ancestors) is not int or not 1 <= max_ancestors <= 16:
            raise DNSResolverError("dns_ancestor_limit_invalid")
        labels = normalized.split(".")
        candidates = [".".join(labels[offset:])
                      for offset in range(min(len(labels), max_ancestors))]
        checked: list[str] = []
        states: list[str] = []
        for candidate in candidates:
            result = self.query(candidate, "CAA", include_dnssec=include_dnssec)
            checked.append(candidate)
            states.append(result.dnssec_state)
            if result.records:
                state = _aggregate_dnssec(states, include_dnssec)
                return CAAPolicyResolution(normalized, result.canonical_name,
                                           result.records, tuple(checked), state, True)
        state = _aggregate_dnssec(states, include_dnssec)
        return CAAPolicyResolution(normalized, None, (), tuple(checked), state,
                                   len(candidates) == len(labels))

    def _configured_resolver(self, *, include_dnssec=False):
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver(configure=True)
            resolver.timeout = self._timeout
            resolver.lifetime = self._timeout
            resolver.cache = None
            # Cap UDP response size. dnspython may retry over TCP if required;
            # the RDATA count and byte limits are enforced above either way.
            resolver.use_edns(edns=0, ednsflags=_DO_FLAG if include_dnssec else 0,
                              payload=1232)
            return resolver
        except Exception:
            raise DNSResolverError("dns_resolver_unavailable") from None


def _normalize_name(name: str) -> str:
    if not isinstance(name, str) or not name or len(name) > 253:
        raise DNSResolverError("dns_name_invalid")
    raw = name[:-1] if name.endswith(".") else name
    if not raw or raw.endswith(".") or any(ch.isspace() for ch in raw):
        raise DNSResolverError("dns_name_invalid")
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        pass
    else:
        raise DNSResolverError("dns_name_invalid")
    labels = raw.split(".")
    if len(labels) < 2:
        raise DNSResolverError("dns_name_invalid")
    ascii_labels = []
    for label in labels:
        try:
            if label.isascii():
                if not _LABEL.fullmatch(label.lower()):
                    raise ValueError
                ascii_label = label.lower()
            elif "_" not in label:
                ascii_label = label.encode("idna").decode("ascii").lower()
            else:
                raise ValueError
        except (UnicodeError, ValueError):
            raise DNSResolverError("dns_name_invalid") from None
        if (not ascii_label or len(ascii_label) > 63
                or ascii_label.startswith("-") or ascii_label.endswith("-")):
            raise DNSResolverError("dns_name_invalid")
        ascii_labels.append(ascii_label)
    normalized = ".".join(ascii_labels)
    if len(normalized) > 253:
        raise DNSResolverError("dns_name_invalid")
    suffix = ".".join(ascii_labels[-2:])
    if ascii_labels[-1] in _SPECIAL_SUFFIXES or suffix in _SPECIAL_SUFFIXES:
        raise DNSResolverError("dns_name_not_public")
    return normalized


def _canonical_name(answer: Any, fallback: str) -> str:
    value = getattr(answer, "canonical_name", None)
    text = str(value).rstrip(".").casefold() if value is not None else fallback
    try:
        return _normalize_name(text)
    except DNSResolverError:
        return fallback


def _dnssec_state(answer: Any, requested: bool, trust_ad: bool) -> str:
    if not requested:
        return "not_requested"
    response = getattr(answer, "response", None)
    flags = getattr(response, "flags", None)
    if type(flags) is not int:
        return "unsupported"
    return "secure" if flags & _AD_FLAG and trust_ad else "indeterminate"


def _aggregate_dnssec(states: list[str], requested: bool) -> str:
    if not requested:
        return "not_requested"
    if not states or "unsupported" in states:
        return "unsupported"
    if "bogus" in states:
        return "bogus"
    if "indeterminate" in states:
        return "indeterminate"
    if all(state == "secure" for state in states):
        return "secure"
    if all(state == "insecure" for state in states):
        return "insecure"
    return "indeterminate"
