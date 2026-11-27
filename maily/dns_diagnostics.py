"""Read-only projections of Stalwart's expected zone and optional Core DNS data.

This module deliberately does not open sockets. Public DNS resolution must be
provided by a host-approved resolver port; when the host does not supply one,
the UI reports that publication could not be verified.
"""
from __future__ import annotations

import re

import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.zone

from .domain import DOMAIN

MAX_DNS_CHECKS = 32
MAX_RECORD_LENGTH = 4096

# Only these sanitized host codes may cross the plugin boundary. Unknown
# exceptions are deliberately collapsed to a generic communication failure.
_DNS_ERROR_CODES = frozenset({
    "dns_name_not_found", "dns_lookup_timeout", "dns_resolver_unavailable",
    "dns_lookup_unavailable", "dns_record_type_not_allowed", "dns_response_invalid",
    "dns_response_limit_exceeded", "dns_name_invalid", "dns_name_not_public",
})


def diagnose_domain_dns(domain, zone_text, *, dkim_signatures=(), resolver=None):
    """Compare expected Stalwart zone values with an optional read-only resolver.

    ``resolver.resolve(name, rrtype)`` must return public record strings. The
    resolver is injected by the host and is never constructed by this plugin.
    """
    domain = _validate_domain(domain)
    expected = {"MX": {}, "SPF": {}, "DMARC": {}, "DKIM": {}}
    parse_status = "available"
    try:
        _collect_zone(domain, zone_text, expected)
    except Exception:
        # Zone text is supplied by the server. An unsupported or malformed
        # format must not break the inventory page or be treated as valid DNS.
        parse_status = "invalid_or_unavailable"

    for signature in dkim_signatures if isinstance(dkim_signatures, (list, tuple)) else ():
        item = _expected_from_signature(domain, signature)
        if item:
            name, value = item
            expected["DKIM"].setdefault(name, set()).add(value)

    queries = [
        ("MX", domain, "MX", expected["MX"].get(domain, set())),
        ("SPF", domain, "TXT", expected["SPF"].get(domain, set())),
        ("DMARC", "_dmarc." + domain, "TXT", expected["DMARC"].get("_dmarc." + domain, set())),
    ]
    for name in sorted(expected["DKIM"]):
        queries.append(("DKIM", name, "TXT", expected["DKIM"][name]))
    queries = queries[:MAX_DNS_CHECKS]

    rows = []
    for kind, name, rrtype, wanted in queries:
        published = None
        lookup_error = None
        if resolver is not None:
            resolve = getattr(resolver, "resolve", None)
            if callable(resolve):
                try:
                    values = resolve(name, rrtype)
                    if isinstance(values, (list, tuple, set)):
                        published = sorted({_normalize(value, rrtype) for value in values
                                            if isinstance(value, str) and len(value) <= MAX_RECORD_LENGTH})
                    else:
                        lookup_error = "invalid_resolver_result"
                except Exception as exc:
                    code = getattr(exc, "code", None)
                    lookup_error = (code if isinstance(code, str)
                                    and code in _DNS_ERROR_CODES
                                    else "dns_lookup_unavailable")
            else:
                lookup_error = "resolver_unavailable"

        if lookup_error:
            status = lookup_error
        elif published is None:
            status = "not_verified"
        elif not wanted:
            status = "not_configured"
        elif not published:
            status = "missing"
        elif {_normalize(value, rrtype) for value in wanted} == set(published):
            status = "match"
        else:
            status = "mismatch"
        rows.append({
            "kind": kind, "name": name,
            "expected": sorted(wanted),
            "published": published,
            "status": status,
            "zone_status": parse_status,
        })
    return rows


def _collect_zone(domain, zone_text, expected):
    if not isinstance(zone_text, str) or not zone_text or len(zone_text) > 128 * 1024:
        raise ValueError("invalid_zone")
    origin = dns.name.from_text(domain + ".")
    # Stalwart's JMAP dnsZoneFile projection can omit the default TTL even
    # though every record is valid for its managed zone. dnspython requires a
    # default when record lines do not carry individual TTLs. The injected
    # value is parser metadata only; it is never displayed or published.
    if not re.search(r"(?im)^\s*\$TTL(?:\s|$)", zone_text):
        zone_text = "$TTL 3600\n" + zone_text
    zone = dns.zone.from_text(zone_text, origin=origin, relativize=False,
                              check_origin=False, rdclass=dns.rdataclass.IN)
    for owner, node in zone.nodes.items():
        owner_text = owner.to_text().rstrip(".").casefold()
        for rdataset in node.rdatasets:
            rdtype = dns.rdatatype.to_text(rdataset.rdtype)
            if rdtype == "MX" and owner_text == domain:
                for record in rdataset:
                    expected["MX"].setdefault(domain, set()).add(
                        f"{record.preference} {record.exchange.to_text().rstrip('.').casefold()}")
            elif rdtype == "TXT":
                for record in rdataset:
                    value = b"".join(record.strings).decode("utf-8", "strict")
                    if len(value) > MAX_RECORD_LENGTH:
                        continue
                    if owner_text == domain and value.casefold().startswith("v=spf1"):
                        expected["SPF"].setdefault(domain, set()).add(value)
                    elif owner_text == "_dmarc." + domain and value.casefold().startswith("v=dmarc1"):
                        expected["DMARC"].setdefault(owner_text, set()).add(value)
                    elif owner_text.endswith("._domainkey." + domain) and value.casefold().startswith("v=dkim1"):
                        expected["DKIM"].setdefault(owner_text, set()).add(value)


def _expected_from_signature(domain, signature):
    if not isinstance(signature, dict):
        return None
    selector = signature.get("selector")
    public_key = signature.get("publicKey")
    signature_type = signature.get("@type", "")
    if (not isinstance(selector, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", selector)
            or not isinstance(public_key, str) or not public_key or len(public_key) > 4096):
        return None
    algorithm = "rsa" if "Rsa" in signature_type else "ed25519" if "Ed25519" in signature_type else None
    if algorithm is None:
        return None
    return (f"{selector}._domainkey.{domain}".casefold(),
            f"v=DKIM1; k={algorithm}; p={public_key}")


def _normalize(value, rrtype):
    text = " ".join(value.strip().split())
    if rrtype == "MX":
        parts = text.rstrip(".").split()
        return (parts[0] + " " + parts[1].rstrip(".").casefold()) if len(parts) == 2 else text.casefold()
    if rrtype == "TXT":
        # DNS text character strings can be emitted as adjacent quoted chunks.
        text = re.sub(r'"\s+"', "", text).strip('"')
        return ";".join(part.strip() for part in text.split(";") if part.strip())
    return text.casefold()


def _validate_domain(domain):
    if not isinstance(domain, str) or not DOMAIN.fullmatch(domain.casefold()):
        raise ValueError("unsupported_domain")
    return domain.casefold()
