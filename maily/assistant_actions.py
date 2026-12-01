"""Read-only assistant actions compatible with the Core MCP candidate."""
from __future__ import annotations

import re
from collections.abc import Mapping

from flask import g, has_request_context

from maily.core_adapter import core
from maily.errors import EmailProviderError


class AssistantActionRefused(RuntimeError):
    """Sanitized action refusal; never carries provider or customer details."""

    def __init__(self, reason_code: str):
        allowed = {"account_context_required", "email_service_unavailable",
                   "mail_inventory_unavailable", "domain_reference_required",
                   "domain_not_associated", "domain_not_observed",
                   "parameters_invalid"}
        self.reason_code = reason_code if reason_code in allowed else "mail_inventory_unavailable"
        super().__init__(self.reason_code)


def _validate_filter(parameters):
    if not isinstance(parameters, Mapping) or parameters.get("association_filter") != "active" \
            or set(parameters) != {"association_filter"}:
        raise AssistantActionRefused("parameters_invalid")


def _authorized_snapshot(client):
    """Resolve only the broker-supplied account and its active Maily links.

    This intentionally does not call service_entitlements: the current Core
    candidate's limits port is session-bound and is not OAuth-aware. The Core
    broker has already applied the live service/capability authorization.
    """
    account_id = getattr(client, "access_account_id", None)
    if not isinstance(account_id, str) or not account_id:
        raise AssistantActionRefused("account_context_required")
    registry = getattr(core, "resource_context", None)
    storage = getattr(core, "plugin_storage", None)
    own_services = getattr(registry, "own_services", None)
    if storage is None or not callable(own_services):
        raise AssistantActionRefused("email_service_unavailable")
    try:
        services = own_services(permission="email:view", context=client)
    except Exception:
        raise AssistantActionRefused("email_service_unavailable") from None
    service = next((item for item in services if isinstance(item, Mapping)
                    and item.get("service_key") == "maily.email"
                    and isinstance(item.get("id"), str)), None)
    if service is None:
        raise AssistantActionRefused("email_service_unavailable")
    service_id = service["id"]
    def active_links():
        with storage.transaction() as db:
            domain_rows = [dict(row) for row in db.execute(
                "SELECT domain,resource_id FROM maily_domain_service_links "
                "WHERE account_id=? AND service_id=? AND state='active' "
                "AND registry_state='active'", (account_id, service_id))]
            mailbox_rows = [dict(row) for row in db.execute(
                "SELECT domain,remote_id,address,resource_id FROM maily_mailbox_service_links "
                "WHERE account_id=? AND service_id=? AND state='active' "
                "AND registry_state='active'", (account_id, service_id))]
        return domain_rows, mailbox_rows

    domain_links, mailbox_links = active_links()
    from maily.handlers.email_manager import adapter, inventory
    try:
        observed = inventory(adapter())
    except (EmailProviderError, PermissionError, RuntimeError, ValueError):
        raise AssistantActionRefused("mail_inventory_unavailable") from None
    # A Core/Registry revocation racing the upstream read must not leave the
    # earlier association snapshot usable for the response.
    try:
        current_services = own_services(permission="email:view", context=client)
        current_service = next((item for item in current_services
                                if isinstance(item, Mapping)
                                and item.get("service_key") == "maily.email"
                                and item.get("id") == service_id), None)
    except Exception:
        current_service = None
    current_domain_links, current_mailbox_links = active_links()
    if (current_service is None
            or {(row["domain"], row["resource_id"]) for row in current_domain_links}
            != {(row["domain"], row["resource_id"]) for row in domain_links}
            or {(row["domain"], row["remote_id"], row["address"], row["resource_id"])
                for row in current_mailbox_links}
            != {(row["domain"], row["remote_id"], row["address"], row["resource_id"])
                for row in mailbox_links}):
        raise AssistantActionRefused("email_service_unavailable")
    domains_by_name = {str(item.get("name", "")).casefold(): item
                       for item in observed.get("domains", []) if isinstance(item, Mapping)}
    active_domains = {str(row["domain"]).casefold(): row for row in domain_links}
    domains = [(active_domains[name], item) for name, item in domains_by_name.items()
               if name in active_domains]
    allowed_mailboxes = {(str(row["domain"]).casefold(), str(row["remote_id"]),
                          str(row["address"]).casefold()): row for row in mailbox_links}
    mailboxes = []
    for item in observed.get("accounts", []):
        if not isinstance(item, Mapping):
            continue
        key = (str(item.get("domain", "")).casefold(), str(item.get("id", "")),
               str(item.get("name", "")).casefold())
        link = allowed_mailboxes.get(key)
        if link is not None:
            mailboxes.append((link, item))
    return client, service_id, domains, mailboxes


def list_domains(*, parameters, principal, client, resource_id, idempotency_key):
    _validate_filter(parameters)
    _context, _service_id, domains, mailboxes = _authorized_snapshot(client)
    counts = {}
    for _link, mailbox in mailboxes:
        domain = str(mailbox.get("domain", "")).casefold()
        counts[domain] = counts.get(domain, 0) + 1
    result = []
    for _link, remote in domains:
        name = str(remote.get("name", "")).casefold()
        enabled = remote.get("enable")
        result.append({"domain": name,
                       "state": "active" if enabled is True else
                                "suspended" if enabled is False else "not_determined",
                       "mailbox_count": counts.get(name, 0)})
    return {"domains": result[:100], "truncated": len(result) > 100}


def list_mailboxes(*, parameters, principal, client, resource_id, idempotency_key):
    _validate_filter(parameters)
    _context, _service_id, _domains, mailboxes = _authorized_snapshot(client)
    result = []
    for _link, remote in mailboxes:
        row = {"address": str(remote.get("name", "")).casefold(),
               "domain": str(remote.get("domain", "")).casefold(),
               "state": remote.get("suspension_state", "not_determined")}
        for field, source in (("used_bytes", "usedQuota"), ("quota_bytes", "quota")):
            value = remote.get(source)
            if type(value) is int and 0 <= value <= 1099511627776:
                row[field] = value
        result.append(row)
    return {"mailboxes": result[:100], "truncated": len(result) > 100}


def read_domain_diagnostics(*, parameters, principal, client, resource_id,
                            idempotency_key):
    domain = parameters.get("expected_domain") if isinstance(parameters, Mapping) else None
    if not isinstance(parameters, Mapping) or set(parameters) != {"expected_domain"}:
        raise AssistantActionRefused("parameters_invalid")
    if (not isinstance(resource_id, str) or not resource_id
            or not isinstance(domain, str) or not re.fullmatch(
                r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                domain.casefold())):
        raise AssistantActionRefused("domain_reference_required")
    _context, _service_id, domains, _mailboxes = _authorized_snapshot(client)
    matched = [(link, remote) for link, remote in domains
               if str(link.get("domain", "")).casefold() == domain.casefold()
               and str(link.get("resource_id", "")) == resource_id]
    if len(matched) != 1:
        raise AssistantActionRefused("domain_not_associated")
    _link, remote = matched[0]
    from maily.handlers.email_manager import safe_dkim_snapshot, safe_dns_diagnostics, safe_dns_snapshot
    provider = __import__("maily.handlers.email_manager", fromlist=["adapter"]).adapter()
    dns_records, dns_status = safe_dns_snapshot(provider, domain.casefold())
    signatures, dkim_status = safe_dkim_snapshot(provider, remote.get("id"))
    checks, diagnostic_status = safe_dns_diagnostics(domain.casefold(), dns_records, signatures)
    return {
        "domain": domain.casefold(),
        "dns_status": str(dns_status), "dns_record_count": len(dns_records),
        "dkim_status": str(dkim_status), "dkim_signature_count": len(signatures),
        "diagnostic_status": str(diagnostic_status),
        "diagnostic_codes": [str(item.get("code", "unknown"))[:64] for item in checks
                             if isinstance(item, Mapping)][:32],
        "diagnostics_truncated": len(checks) > 32,
    }


def handlers_for_services(services):
    """Bind only the validated host service bundle to action request context."""
    def bind(handler):
        def invoke(**kwargs):
            if has_request_context():
                g.maily_services = services
            return handler(**kwargs)
        return invoke

    return {"domains.list": bind(list_domains),
            "mailboxes.list": bind(list_mailboxes),
            "domain.diagnostics": bind(read_domain_diagnostics)}
