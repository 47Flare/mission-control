"""Read-only assistant actions compatible with the Core MCP candidate."""
from __future__ import annotations

import hashlib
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
                   "parameters_invalid", "authorization_denied",
                   "action_unavailable", "idempotency_key_invalid",
                   "mailbox_reference_required", "quota_invalid", "alias_invalid",
                   "mailbox_scope_changed", "mailbox_operation_not_authorized",
                   "mailbox_not_associated",
                   "email_service_not_associated", "email_limits_unavailable",
                   "email_entitlement_unknown", "email_storage_limit_reached",
                   "email_mailbox_limit_reached", "email_usage_unknown",
                   "email_mailbox_inventory_incomplete"}
        self.reason_code = reason_code if reason_code in allowed else "mail_inventory_unavailable"
        super().__init__(self.reason_code)


_MAILBOX_WRITE_ACTIONS = {
    "mailbox.quota": ("quota", "mailbox.quota"),
    "mailbox.suspend": ("suspend", "mailbox.suspend"),
    "mailbox.reactivate": ("reactivate", "mailbox.reactivate"),
    "mailbox.alias.create": ("alias_add", "alias.create"),
    "mailbox.alias.delete": ("alias_remove", "alias.delete"),
    "mailbox.delete": ("delete", "mailbox.delete"),
}


def _require_write_execution(action_id, resource_id, principal, client,
                             assistant_action_context):
    from maily.services.core_write_authorization import (
        WriteAuthorizationDenied, host_action_context,
    )
    try:
        action_context = host_action_context(
            assistant_action_context, action_id, resource_id, client)
    except WriteAuthorizationDenied:
        raise AssistantActionRefused("authorization_denied") from None
    supplied_identity = getattr(principal, "identity", None)
    if (supplied_identity is None
            or not isinstance(getattr(supplied_identity, "subject_id", None), str)
            or not supplied_identity.subject_id
            or not isinstance(resource_id, str) or not resource_id):
        raise AssistantActionRefused("authorization_denied")
    return action_context


def _validate_write_parameters(action_id, parameters):
    operation = _MAILBOX_WRITE_ACTIONS[action_id][0]
    required = {"expected_address", "quota_bytes"} if operation == "quota" else (
        {"expected_address", "alias"} if operation in {"alias_add", "alias_remove"}
        else {"expected_address"})
    if not isinstance(parameters, Mapping) or set(parameters) != required:
        raise AssistantActionRefused("parameters_invalid")
    address = parameters.get("expected_address")
    from maily.domain import EMAIL
    if not isinstance(address, str) or not EMAIL.fullmatch(address):
        raise AssistantActionRefused("mailbox_reference_required")
    value = parameters.get("quota_bytes") if operation == "quota" else None
    from maily.domain import MAX_QUOTA
    if operation == "quota" and (type(value) is not int or not 1 <= value <= MAX_QUOTA):
        raise AssistantActionRefused("quota_invalid")
    if operation in {"alias_add", "alias_remove"}:
        value = parameters.get("alias")
        if (not isinstance(value, str) or not EMAIL.fullmatch(value)
                or value.rsplit("@", 1)[-1].casefold()
                != address.rsplit("@", 1)[-1].casefold()
                or value.casefold() == address.casefold()):
            raise AssistantActionRefused("alias_invalid")
    return address, value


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
    for link, remote in mailboxes:
        row = {"mailbox_ref": str(link.get("resource_id", "")),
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


def _write_mailbox(action_id, *, parameters, principal, client, resource_id,
                   idempotency_key, assistant_action_context=None):
    execution = _require_write_execution(action_id, resource_id, principal, client,
                                         assistant_action_context)
    if not isinstance(idempotency_key, str) or not 16 <= len(idempotency_key) <= 128:
        raise AssistantActionRefused("idempotency_key_invalid")
    operation, authorization_action = _MAILBOX_WRITE_ACTIONS[action_id]
    address, value = _validate_write_parameters(action_id, parameters)

    from maily.services.core_write_authorization import (
        WriteAuthorizationDenied, authorize_mailbox_operation, enforce_live_limits,
    )
    from maily.core_limits import MailyServiceUnavailable
    from maily.handlers.email_manager import _write_adapter
    from maily.services import remote_mail_operations

    # Resolve the canonical Registry resource before touching the adapter.
    context, _scope, domain, remote_id, canonical_address = _resolve_action_mailbox(
        resource_id, client, authorization_action, address,
        assistant_action_context)
    if context != execution.client or canonical_address != address.casefold():
        raise AssistantActionRefused("mailbox_scope_changed")
    try:
        scope = authorize_mailbox_operation(
            domain, remote_id, canonical_address, authorization_action,
            assistant_action_context=assistant_action_context)
    except (WriteAuthorizationDenied, PermissionError, RuntimeError):
        raise AssistantActionRefused("mailbox_operation_not_authorized") from None
    provider = _write_adapter()

    def pre_write(operation_id=None):
        fresh_context, fresh_scope, fresh_domain, fresh_id, fresh_address = (
            _resolve_action_mailbox(resource_id, client, authorization_action, address,
                                    assistant_action_context))
        # authorize_mailbox_operation rebinds the request gate immediately before
        # the adapter mutation; the operation journal also persists this scope.
        fresh_scope = authorize_mailbox_operation(
            fresh_domain, fresh_id, fresh_address, authorization_action,
            assistant_action_context=assistant_action_context)
        if (fresh_context != context or fresh_domain != domain or fresh_id != remote_id
                or fresh_address != canonical_address
                or fresh_scope.account_id != scope.account_id
                or fresh_scope.service_id != scope.service_id
                or fresh_scope.mailbox_association_id != scope.mailbox_association_id
                or fresh_scope.mailbox_resource_id != resource_id):
            raise AssistantActionRefused("mailbox_scope_changed")
        enforce_live_limits(fresh_scope, provider,
                            requested_bytes=value if operation == "quota" else None,
                            creating=False, remote_id=remote_id,
                            operation_id=operation_id)
        # Inventory/limit reads can take long enough for an OAuth family,
        # action grant, service permission or Registry resource to be revoked.
        # Revalidate through the host-owned callbacks at the last point before
        # the operation engine invokes the provider mutation.
        from maily.services.core_write_authorization import host_action_context
        host_action_context(assistant_action_context, action_id, resource_id, client)

    key = hashlib.sha256(
        ("maily-assistant:" + action_id + ":" + idempotency_key).encode("utf-8")
    ).hexdigest()[:32]  # Maily journal contract is exactly 128-bit hexadecimal.
    actor = principal.identity.subject_id
    # Pass the canonical opaque Registry reference. The Core audit adapter
    # hashes it before emission; mailbox addresses stay in the business path.
    audit_ref = resource_id
    try:
        core.audit.record(actor, "remote_email_operation_requested", audit_ref,
                          "operation=" + operation)
        result = remote_mail_operations.execute(
            provider, actor, key, operation, domain, canonical_address, remote_id,
            canonical_address if operation == "delete" else value,
            pre_write=pre_write,
            assistant_action_context=assistant_action_context)
    except (remote_mail_operations.OperationUncertain,
            remote_mail_operations.OperationConflict) as exc:
        code = getattr(exc, "code", "operation_unavailable")
        allowed = {"operation_uncertain", "operation_pending", "operation_failed",
                   "operation_rejected", "idempotency_conflict", "authorization_changed",
                   "operation_scope_missing", "operation_scope_changed",
                   "quota_below_usage", "operation_missing"}
        code = code if isinstance(code, str) and code in allowed else "operation_unavailable"
        operation_id = getattr(exc, "operation_id", None)
        if isinstance(exc, remote_mail_operations.OperationUncertain):
            core.audit.record(actor, "remote_email_" + operation, audit_ref,
                              "uncertain")
            return {"state": "uncertain", "reason_code": code,
                    **({"operation_id": operation_id}
                       if isinstance(operation_id, str) and re.fullmatch(
                           r"[0-9a-f]{32}", operation_id) else {})}
        core.audit.record(actor, "operation_refused", audit_ref,
                          "operation=" + operation + "; reason_code=" + code)
        return {"state": "refused", "reason_code": code,
                **({"operation_id": operation_id}
                   if isinstance(operation_id, str) and re.fullmatch(
                       r"[0-9a-f]{32}", operation_id) else {})}
    except AssistantActionRefused as exc:
        code = exc.reason_code
        core.audit.record(actor, "operation_refused", audit_ref,
                          "operation=" + operation + "; reason_code=" + code)
        return {"state": "refused", "reason_code": code}
    except MailyServiceUnavailable as exc:
        allowed = {"email_service_not_associated", "email_limits_unavailable",
                   "email_entitlement_unknown", "email_storage_limit_reached",
                   "email_mailbox_limit_reached", "email_usage_unknown",
                   "email_mailbox_inventory_incomplete", "email_entitlement_drift",
                   "email_pending_quota_unknown", "email_pending_mailbox_unknown"}
        code = exc.code if exc.code in allowed else "email_limits_unavailable"
        core.audit.record(actor, "operation_refused", audit_ref,
                          "operation=" + operation + "; reason_code=" + code)
        return {"state": "refused", "reason_code": code}
    except (WriteAuthorizationDenied, PermissionError):
        core.audit.record(actor, "operation_refused", audit_ref,
                          "operation=" + operation + "; reason_code=authorization_denied")
        return {"state": "refused", "reason_code": "authorization_denied"}
    except RuntimeError:
        core.audit.record(actor, "operation_refused", audit_ref,
                          "operation=" + operation + "; reason_code=operation_unavailable")
        return {"state": "refused", "reason_code": "operation_unavailable"}
    if not isinstance(result, Mapping) or result.get("state") != "confirmed":
        return {"state": "uncertain", "reason_code": "operation_unconfirmed"}
    core.audit.record(actor, "remote_email_" + operation, audit_ref,
                      "confirmed")
    return {"state": "confirmed", "operation": operation,
            "operation_id": result["id"], "replayed": result.get("replayed") is True}


def _resolve_action_mailbox(resource_id, client, operation, expected_address,
                            assistant_action_context):
    from maily.services.core_write_authorization import (
        WriteAuthorizationDenied, authorize_mailbox_operation,
    )
    if not isinstance(resource_id, str) or not resource_id or len(resource_id) > 256:
        raise AssistantActionRefused("mailbox_reference_required")
    account_id = getattr(client, "access_account_id", None)
    if not isinstance(account_id, str) or not account_id:
        raise AssistantActionRefused("account_context_required")
    with core.plugin_storage.transaction() as db:
        rows = [dict(row) for row in db.execute(
            "SELECT domain,remote_id,address,resource_id FROM maily_mailbox_service_links "
            "WHERE account_id=? AND resource_id=? AND state='active' "
            "AND registry_state='active' ORDER BY created_at DESC LIMIT 2",
            (account_id, resource_id))]
    if (len(rows) != 1 or rows[0]["address"].casefold() != expected_address.casefold()):
        raise AssistantActionRefused("mailbox_not_associated")
    row = rows[0]
    try:
        scope = authorize_mailbox_operation(row["domain"], row["remote_id"],
                                            row["address"], operation,
                                            assistant_action_context=assistant_action_context)
    except (WriteAuthorizationDenied, PermissionError, RuntimeError):
        raise AssistantActionRefused("mailbox_operation_not_authorized") from None
    if scope.mailbox_resource_id != resource_id or scope.account_id != account_id:
        raise AssistantActionRefused("mailbox_scope_changed")
    return scope.context, scope, row["domain"].casefold(), row["remote_id"], row["address"].casefold()


def mailbox_quota(**kwargs):
    return _write_mailbox("mailbox.quota", **kwargs)


def mailbox_suspend(**kwargs):
    return _write_mailbox("mailbox.suspend", **kwargs)


def mailbox_reactivate(**kwargs):
    return _write_mailbox("mailbox.reactivate", **kwargs)


def mailbox_alias_create(**kwargs):
    return _write_mailbox("mailbox.alias.create", **kwargs)


def mailbox_alias_delete(**kwargs):
    return _write_mailbox("mailbox.alias.delete", **kwargs)


def mailbox_delete(**kwargs):
    return _write_mailbox("mailbox.delete", **kwargs)


def handlers_for_services(services):
    """Bind only the validated host service bundle to action request context."""
    handler_map = {
        "domains.list": list_domains,
        "mailboxes.list": list_mailboxes,
        "domain.diagnostics": read_domain_diagnostics,
        "mailbox.quota": mailbox_quota,
        "mailbox.suspend": mailbox_suspend,
        "mailbox.reactivate": mailbox_reactivate,
        "mailbox.alias.create": mailbox_alias_create,
        "mailbox.alias.delete": mailbox_alias_delete,
        "mailbox.delete": mailbox_delete,
    }

    def bind(action_id, handler):
        def invoke(**kwargs):
            if has_request_context():
                g.maily_services = services
            return handler(**kwargs)
        return invoke

    return {action_id: bind(action_id, handler)
            for action_id, handler in handler_map.items()}
