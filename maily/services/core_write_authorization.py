"""Fail-closed Core authorization and per-resource Stalwart write scope."""
from __future__ import annotations

import json
from dataclasses import dataclass
from collections.abc import Mapping

from maily.core_adapter import core
from maily.core_limits import LIMIT_PERMISSION, SERVICE_KEY, service_snapshot
from maily.core_limits import enforce_account_quota
from maily.core_limits import MailyServiceUnavailable


@dataclass(frozen=True)
class AuthorizedMailScope:
    context: object
    account_id: str
    service_id: str
    domain: str
    domain_association_id: str
    domain_resource_id: str
    mailbox_association_id: str | None = None
    mailbox_resource_id: str | None = None
    mailbox_remote_id: str | None = None
    mailbox_address: str | None = None


class WriteAuthorizationDenied(PermissionError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _parse_scope(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return None
    if not isinstance(value, Mapping):
        return None
    account_id, service_id, domain = (value.get("account_id"), value.get("service_id"),
                                      value.get("domain"))
    operations = value.get("operations")
    if (not all(isinstance(item, str) and item and len(item) <= 256
                for item in (account_id, service_id, domain))
            or not isinstance(operations, (list, tuple, set, frozenset))
            or not operations
            or any(not isinstance(item, str) or len(item) > 64 for item in operations)):
        return None
    return account_id, service_id, domain.casefold(), frozenset(operations)


def write_scope_enabled(action: str, *, account_id: str, service_id: str,
                        domain: str) -> bool:
    """Require an exact server-side allowlist entry and the action-specific gate."""
    raw = core.configuration.get("STALWART_WRITE_SCOPE", None)
    parsed = _parse_scope(raw)
    return bool(parsed and parsed[0] == account_id and parsed[1] == service_id
                and parsed[2] == domain.casefold() and action in parsed[3])


def _account_context(account_id):
    identity = core.identity.current_identity()
    if identity is None or identity.authenticated is not True:
        raise WriteAuthorizationDenied("identity_required")
    resolver = getattr(core, "account_context", None)
    if identity.role == "superadmin":
        context = resolver(account_id) if callable(resolver) else None
    else:
        context = core.identity.current_account_context(required=False)
    if (context is None or getattr(context, "access_account_id", None) != account_id
            or not core.authorization.has_current_permission("email", "manage")):
        raise WriteAuthorizationDenied("account_context_denied")
    return context


def _resolve(domain, action, *, mailbox=None):
    if getattr(core, "resource_context", None) is None:
        raise WriteAuthorizationDenied("core_resource_registry_unavailable")
    storage = getattr(core, "plugin_storage", None)
    if storage is None:
        raise WriteAuthorizationDenied("maily_private_storage_unavailable")
    with storage.transaction() as db:
        domain_link = db.execute(
            "SELECT account_id,service_id,association_id,resource_id,state "
            "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
            (domain,),
        ).fetchone()
        if domain_link is None or domain_link["state"] != "active":
            raise WriteAuthorizationDenied("email_domain_not_associated")
        account_id = domain_link["account_id"]
        context = _account_context(account_id)
        service = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
        if service.service_id != domain_link["service_id"]:
            raise WriteAuthorizationDenied("email_service_association_changed")
        registry = core.resource_context
        owned = registry.own_services(permission=LIMIT_PERMISSION, context=context)
        if not any(item.get("id") == service.service_id
                   and item.get("service_key") == SERVICE_KEY for item in owned):
            raise WriteAuthorizationDenied("email_service_revoked")
        domain_resource_id = domain_link["resource_id"]
        get_resource = getattr(registry, "get", None)
        if (not isinstance(domain_resource_id, str) or not domain_resource_id
                or not callable(get_resource)
                or get_resource(domain_resource_id, permission=LIMIT_PERMISSION) is None):
            raise WriteAuthorizationDenied("email_domain_resource_revoked")
        mailbox_values = (None, None, None, None)
        if mailbox is not None:
            remote_id, address = mailbox
            mailbox_link = db.execute(
                "SELECT association_id,resource_id,remote_id,address,account_id,service_id,state "
                "FROM maily_mailbox_service_links WHERE domain=? COLLATE NOCASE "
                "AND remote_id=? AND address=? COLLATE NOCASE ORDER BY created_at DESC LIMIT 1",
                (domain, remote_id, address),
            ).fetchone()
            if (mailbox_link is None or mailbox_link["state"] != "active"
                    or mailbox_link["account_id"] != account_id
                    or mailbox_link["service_id"] != service.service_id):
                raise WriteAuthorizationDenied("email_mailbox_not_associated")
            mailbox_resource_id = mailbox_link["resource_id"]
            if (not isinstance(mailbox_resource_id, str) or not mailbox_resource_id
                    or get_resource(mailbox_resource_id, permission=LIMIT_PERMISSION) is None):
                raise WriteAuthorizationDenied("email_mailbox_resource_revoked")
            mailbox_values = (mailbox_link["association_id"], mailbox_resource_id,
                             mailbox_link["remote_id"], mailbox_link["address"])
        scope = _parse_scope(core.configuration.get("STALWART_WRITE_SCOPE", None))
        if (scope is None or scope[0] != account_id or scope[1] != service.service_id
                or scope[2] != domain.casefold() or action not in scope[3]):
            raise WriteAuthorizationDenied("email_write_scope_disabled")
        return AuthorizedMailScope(
            context=context, account_id=account_id, service_id=service.service_id,
            domain=domain.casefold(), domain_association_id=domain_link["association_id"],
            domain_resource_id=domain_resource_id,
            mailbox_association_id=mailbox_values[0], mailbox_resource_id=mailbox_values[1],
            mailbox_remote_id=mailbox_values[2], mailbox_address=mailbox_values[3])


def authorize_domain_operation(domain, action):
    return _resolve(domain, action)


def authorize_domain_creation(domain, action="domain.create", *, connection=None,
                              allow_linked=False):
    """Resolve a trusted configured account/service for first-time domain creation."""
    identity = core.identity.current_identity()
    if (identity is None or identity.authenticated is not True
            or identity.role != "superadmin"
            or not core.authorization.has_current_permission("email", "manage")):
        raise WriteAuthorizationDenied("superadmin_permission_denied")
    scope = _parse_scope(core.configuration.get("STALWART_WRITE_SCOPE", None))
    if scope is None or scope[2] != domain.casefold() or action not in scope[3]:
        raise WriteAuthorizationDenied("email_write_scope_disabled")
    resolver = getattr(core, "account_context", None)
    context = resolver(scope[0]) if callable(resolver) else None
    if context is None or getattr(context, "access_account_id", None) != scope[0]:
        raise WriteAuthorizationDenied("account_context_denied")
    service = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
    if service.service_id != scope[1]:
        raise WriteAuthorizationDenied("email_service_association_changed")
    services = core.resource_context.own_services(
        permission=LIMIT_PERMISSION, context=context)
    if not any(item.get("id") == service.service_id
               and item.get("service_key") == SERVICE_KEY for item in services):
        raise WriteAuthorizationDenied("email_service_revoked")
    if connection is None:
        with core.plugin_storage.transaction() as db:
            existing = db.execute(
                "SELECT account_id,service_id,association_id,resource_id,state "
                "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
                (domain,)).fetchone()
    else:
        existing = connection.execute(
            "SELECT account_id,service_id,association_id,resource_id,state "
            "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
            (domain,)).fetchone()
    if existing is not None:
        if (not allow_linked or existing["state"] != "active"
                or existing["account_id"] != scope[0]
                or existing["service_id"] != service.service_id
                or not isinstance(existing["resource_id"], str)
                or core.resource_context.get(existing["resource_id"],
                                             permission=LIMIT_PERMISSION) is None):
            raise WriteAuthorizationDenied("email_domain_already_linked")
        return AuthorizedMailScope(
            context=context, account_id=scope[0], service_id=service.service_id,
            domain=domain.casefold(), domain_association_id=existing["association_id"],
            domain_resource_id=existing["resource_id"])
    return AuthorizedMailScope(
        context=context, account_id=scope[0], service_id=scope[1], domain=domain.casefold(),
        domain_association_id="pending", domain_resource_id="pending")


def authorize_mailbox_operation(domain, remote_id, address, action):
    return _resolve(domain, action, mailbox=(remote_id, address))


def enforce_live_limits(scope, provider, *, requested_bytes, creating,
                        remote_id=None, operation_id=None):
    """Reconcile current service links with JMAP before applying an entitlement."""
    from maily.handlers.email_manager import inventory

    snapshot = service_snapshot(core, permission=LIMIT_PERMISSION,
                                context=scope.context)
    if snapshot.service_id != scope.service_id:
        raise MailyServiceUnavailable("email_service_association_changed")
    observed = inventory(provider)
    live = {str(item.get("id")): item for item in observed["accounts"]
            if isinstance(item, Mapping) and isinstance(item.get("id"), str)}
    storage = core.plugin_storage
    with storage.transaction() as db:
        domains = {str(row[0]).casefold() for row in db.execute(
            "SELECT domain FROM maily_domain_service_links WHERE account_id=? "
            "AND service_id=? AND state='active'", (scope.account_id, scope.service_id))}
        links = [dict(row) for row in db.execute(
            "SELECT domain,remote_id,address FROM maily_mailbox_service_links "
            "WHERE account_id=? AND service_id=? AND state='active'",
            (scope.account_id, scope.service_id))]
        pending_creates = db.execute(
            "SELECT COUNT(*),COALESCE(SUM(c.quota_bytes),0) "
            "FROM maily_remote_account_creates c JOIN maily_domain_service_links d "
            "ON d.domain=c.domain COLLATE NOCASE "
            "WHERE c.client_id=? AND d.account_id=? AND d.service_id=? "
            "AND d.state='active' AND c.state IN ('pending','uncertain') "
            "AND (? IS NULL OR c.id!=?)",
            (scope.account_id, scope.account_id, scope.service_id,
             operation_id, operation_id)).fetchone()
        pending_updates = [dict(row) for row in db.execute(
            "SELECT remote_id,desired FROM maily_remote_operations "
            "WHERE action='quota' AND state IN ('pending','uncertain') "
            "AND (? IS NULL OR id!=?)", (operation_id, operation_id))]
    linked = {(row["domain"].casefold(), str(row["remote_id"]),
               row["address"].casefold()) for row in links}
    service_accounts = [item for item in observed["accounts"]
                        if str(item.get("domain", "")).casefold() in domains]
    by_remote = {str(item.get("id")): item for item in service_accounts
                 if isinstance(item.get("id"), str)}
    if any((str(item.get("domain", "")).casefold(), str(item.get("id")),
            str(item.get("name", "")).casefold()) not in linked
           for item in service_accounts):
        raise MailyServiceUnavailable("email_unassociated_remote_mailbox")
    if set(by_remote) != {item[1] for item in linked}:
        raise MailyServiceUnavailable("email_mailbox_inventory_incomplete")
    quotas = [item.get("quota") for item in by_remote.values()]
    usages = [item.get("used") for item in by_remote.values()]
    if (any(type(value) is not int or value < 0 for value in quotas)
            or any(type(value) is not int or value < 0 for value in usages)):
        raise MailyServiceUnavailable("email_usage_unknown")
    count, allocated, used = len(by_remote), sum(quotas), sum(usages)
    count += int(pending_creates[0] or 0)
    allocated += int(pending_creates[1] or 0)
    for operation in pending_updates:
        if str(operation["remote_id"]) not in by_remote:
            continue
        current = by_remote.get(str(operation["remote_id"]))
        try:
            reserved = int(operation["desired"])
        except (TypeError, ValueError):
            raise MailyServiceUnavailable("email_pending_quota_unknown") from None
        if current is not None and type(current.get("quota")) is int:
            allocated += max(0, reserved - current["quota"])
        else:
            raise MailyServiceUnavailable("email_pending_mailbox_unknown")
    if creating:
        requested = requested_bytes
    else:
        current = by_remote.get(str(remote_id))
        if current is None:
            raise MailyServiceUnavailable("email_mailbox_not_associated")
        allocated -= current["quota"]
        requested = requested_bytes
    return enforce_account_quota(
        snapshot, mailbox_count=count, allocated_bytes=allocated,
        used_bytes=used, requested_bytes=requested, creating=creating)
