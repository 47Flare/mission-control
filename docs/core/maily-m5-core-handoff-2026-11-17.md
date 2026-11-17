# Maily M5 — Core integration handoff (2026-11-17)

## Service catalog API

The Core Dashboard form and `AdministrationStore` already supported a declared
service key, but `POST /api/v1/core/services` omitted `service_key` when calling
the store. The JSON API fix is in this Atlas branch: it validates the key
against the active host-approved plugin manifest, persists the key, rejects
duplicate keys, and prevents `PATCH` from transferring or changing a declared
key. The account association remains a separate, explicit Superadmin API
operation. CSRF, `admin:core`, and store audit remain in force.

The Maily manifest's `maily.email` key is covered by a synthetic API test that
creates a catalog entry, associates it with a synthetic account, activates the
association, and resolves the same association through the host service
resolver. No operational account or package was changed.

## DNS resolver finding

The Core injects `core.dns_resolver` for Maily through its host-approved
`PluginSource`; the delivered interface is `resolve(name, record_type) ->
list[str]`, matching the Maily call site in `maily/handlers/email_manager.py`.
The Core resolver raises sanitized errors with a stable `.code` field.

Read-only queries from CT 47000 using the active Core venv succeeded for public
MX/TXT/DMARC lookups of `47flare.com`. Queries for the Maily test domain
returned the sanitized Core code `dns_name_not_found` (NXDOMAIN). The Core
journal filter found no DNS-specific log entries; the resolver intentionally
does not log query names or upstream details.

In the Maily checkout inspected for this handoff (`agent/maily-plugin`, HEAD
`ee8fba0`), `maily/dns_diagnostics.py` catches all resolver exceptions and
reduces them to `type(exc).__name__`. That turns the valid NXDOMAIN result into
`lookup_unavailable`. This is a Maily-side result-classification defect, not a
Core port, dependency, timeout, or CT networking failure. Maily should read
only the resolver exception's allowlisted `.code`; `dns_name_not_found` should
be represented as an empty published answer (then `missing` or
`not_configured`, according to the expected zone), while timeout or resolver
unavailable codes should remain lookup failures. Unknown codes should stay
sanitized and fail closed.

No Maily files, DNS configuration, Stalwart settings, credentials, or public DNS
records were modified. The observation was read-only.
