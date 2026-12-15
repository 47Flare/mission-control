"""Fail-closed Core authorization and per-resource Stalwart write scope."""
from __future__ import annotations

import json
from dataclasses import dataclass
from collections.abc import Mapping
from flask import g, has_request_context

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


# The only live mutations this M6.3 path may authorize. Keeping the action
# names granular makes password, quota, suspension, alias and deletion grants
# independent. Domain lifecycle and mailing-list mutations remain unavailable.
LAB_WRITE_ACTIONS = frozenset({
    "domain.create", "mailbox.create", "mailbox.quota", "mailbox.password",
    "mailbox.suspend", "mailbox.reactivate", "mailbox.delete",
    "alias.create", "alias.delete",
})
LAB_ACCOUNT_NAME = "Maily Laboratory 20261118"
LAB_DOMAIN = "meireles.47flare.com"
LAB_MAILBOX_ADDRESS = "maily-test@meireles.47flare.com"


def _parse_scope(value, *, lab_only=True):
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
            or (lab_only and domain.casefold() != LAB_DOMAIN)
            or any(not isinstance(item, str) or len(item) > 64 for item in operations)):
        return None
    actions = frozenset(operations)
    if not actions or not actions.issubset(LAB_WRITE_ACTIONS):
        return None
    return account_id, service_id, domain.casefold(), actions


def _bind_request_write(scope, action, *, revalidate=None):
    """Bind a validated authorization to this request only."""
    if action not in LAB_WRITE_ACTIONS or not has_request_context():
        raise WriteAuthorizationDenied("email_write_request_scope_unavailable")
    g.maily_authorized_write = (scope.account_id, scope.service_id,
                                scope.domain.casefold(), action,
                                scope.mailbox_remote_id, scope.mailbox_address)
    if callable(revalidate):
        g.maily_write_revalidator = revalidate


def request_write_authorized(action, *, domain=None, mailbox_remote_id=None):
    """True only after a Core-authorized operation has been revalidated."""
    if not has_request_context():
        return False
    bound = getattr(g, "maily_authorized_write", None)
    if not isinstance(bound, tuple) or len(bound) != 6 or bound[3] != action:
        return False
    if not isinstance(domain, str) or bound[2] != domain.casefold():
        return False
    if bound[4] is not None and bound[4] != mailbox_remote_id:
        return False
    revalidate = getattr(g, "maily_write_revalidator", None)
    if callable(revalidate):
        try:
            return revalidate() is True
        except Exception:
            return False
    return True


def write_scope_enabled(action: str, *, account_id: str, service_id: str,
                        domain: str, lab_only=True) -> bool:
    """Require an exact server-side allowlist entry and the action-specific gate."""
    raw = core.configuration.get("STALWART_WRITE_SCOPE", None)
    parsed = _parse_scope(raw, lab_only=lab_only)
    return bool(parsed and parsed[0] == account_id and parsed[1] == service_id
                and parsed[2] == domain.casefold() and action in parsed[3])


def configured_write_scope(action):
    """Return the validated configured scope for safe, action-specific UI hints."""
    parsed = _parse_scope(core.configuration.get("STALWART_WRITE_SCOPE", None))
    return parsed if parsed and action in parsed[3] else None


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


def owned_resource_is_active(registry, resource_id, *, context):
    """Validate a provider-owned reference without misusing consumer ``get``.

    ResourceRegistry ``get`` derives a client context from the current session
    and deliberately has no Superadmin account-context parameter. Maily's
    administrative operations already re-resolve the named lab account and
    active service association; for Superadmin, its private active link is the
    provider-owned source of truth. Client-context callers still use the Core
    resource lookup so consumer access remains resource-authorized.
    """
    if not isinstance(resource_id, str) or not resource_id.strip():
        return False
    identity = core.identity.current_identity()
    if identity is None or identity.authenticated is not True:
        return False
    if identity.role == "superadmin":
        return context is not None
    get_resource = getattr(registry, "get", None)
    return (callable(get_resource)
            and get_resource(resource_id, permission=LIMIT_PERMISSION) is not None)


def _is_maily_lab_account(account_id):
    """Require the explicitly named synthetic account, not merely a configured ID."""
    directory = getattr(core, "account_directory", None)
    listing = getattr(directory, "list_active", None)
    if not callable(listing):
        return False
    try:
        return any(isinstance(item, Mapping) and item.get("id") == account_id
                   and item.get("name") == LAB_ACCOUNT_NAME for item in listing())
    except (PermissionError, RuntimeError, ValueError):
        return False


def _resolve(domain, action, *, mailbox=None):
    if getattr(core, "resource_context", None) is None:
        raise WriteAuthorizationDenied("core_resource_registry_unavailable")
    storage = getattr(core, "plugin_storage", None)
    if storage is None:
        raise WriteAuthorizationDenied("maily_private_storage_unavailable")
    with storage.transaction() as db:
        domain_link = db.execute(
            "SELECT account_id,service_id,association_id,resource_id,state,registry_state "
            "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
            (domain,),
        ).fetchone()
        if (domain_link is None or domain_link["state"] != "active"
                or domain_link["registry_state"] != "active"):
            raise WriteAuthorizationDenied("email_domain_not_associated")
        account_id = domain_link["account_id"]
        context = _account_context(account_id)
        if not _is_maily_lab_account(account_id):
            raise WriteAuthorizationDenied("email_lab_account_mismatch")
        service = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
        if service.service_id != domain_link["service_id"]:
            raise WriteAuthorizationDenied("email_service_association_changed")
        registry = core.resource_context
        owned = registry.own_services(permission=LIMIT_PERMISSION, context=context)
        if not any(item.get("id") == service.service_id
                   and item.get("service_key") == SERVICE_KEY for item in owned):
            raise WriteAuthorizationDenied("email_service_revoked")
        domain_resource_id = domain_link["resource_id"]
        if not owned_resource_is_active(registry, domain_resource_id,
                                        context=context):
            raise WriteAuthorizationDenied("email_domain_resource_revoked")
        mailbox_values = (None, None, None, None)
        if mailbox is not None:
            remote_id, address = mailbox
            mailbox_link = db.execute(
                "SELECT association_id,resource_id,remote_id,address,account_id,service_id,state,registry_state "
                "FROM maily_mailbox_service_links WHERE domain=? COLLATE NOCASE "
                "AND remote_id=? AND address=? COLLATE NOCASE ORDER BY created_at DESC LIMIT 1",
                (domain, remote_id, address),
            ).fetchone()
            if (mailbox_link is None or mailbox_link["state"] != "active"
                    or mailbox_link["registry_state"] != "active"
                    or mailbox_link["account_id"] != account_id
                    or mailbox_link["service_id"] != service.service_id):
                raise WriteAuthorizationDenied("email_mailbox_not_associated")
            mailbox_resource_id = mailbox_link["resource_id"]
            if not owned_resource_is_active(registry, mailbox_resource_id,
                                            context=context):
                raise WriteAuthorizationDenied("email_mailbox_resource_revoked")
            mailbox_values = (mailbox_link["association_id"], mailbox_resource_id,
                             mailbox_link["remote_id"], mailbox_link["address"])
        scope = _parse_scope(core.configuration.get("STALWART_WRITE_SCOPE", None))
        if (scope is None or scope[0] != account_id or scope[1] != service.service_id
                or scope[2] != domain.casefold() or action not in scope[3]):
            raise WriteAuthorizationDenied("email_write_scope_disabled")
        result = AuthorizedMailScope(
            context=context, account_id=account_id, service_id=service.service_id,
            domain=domain.casefold(), domain_association_id=domain_link["association_id"],
            domain_resource_id=domain_resource_id,
            mailbox_association_id=mailbox_values[0], mailbox_resource_id=mailbox_values[1],
            mailbox_remote_id=mailbox_values[2], mailbox_address=mailbox_values[3])
        _bind_request_write(result, action)
        return result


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
    if not _is_maily_lab_account(scope[0]):
        raise WriteAuthorizationDenied("email_lab_account_mismatch")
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
                "SELECT account_id,service_id,association_id,resource_id,state,registry_state "
                "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
                (domain,)).fetchone()
    else:
        existing = connection.execute(
            "SELECT account_id,service_id,association_id,resource_id,state,registry_state "
            "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE",
            (domain,)).fetchone()
    if existing is not None:
        if (not allow_linked or existing["state"] != "active"
                or existing["registry_state"] != "active"
                or existing["account_id"] != scope[0]
                or existing["service_id"] != service.service_id
                or not owned_resource_is_active(
                    core.resource_context, existing["resource_id"], context=context)):
            raise WriteAuthorizationDenied("email_domain_already_linked")
        result = AuthorizedMailScope(
            context=context, account_id=scope[0], service_id=service.service_id,
            domain=domain.casefold(), domain_association_id=existing["association_id"],
            domain_resource_id=existing["resource_id"])
        _bind_request_write(result, action)
        return result
    result = AuthorizedMailScope(
        context=context, account_id=scope[0], service_id=scope[1], domain=domain.casefold(),
        domain_association_id="pending", domain_resource_id="pending")
    _bind_request_write(result, action)
    return result


def authorize_mailbox_operation(domain, remote_id, address, action):
    identity = core.identity.current_identity()
    if identity is not None and identity.authenticated is True and identity.role == "client":
        return _resolve_client_mailbox_operation(domain, remote_id, address, action)
    if not isinstance(address, str) or address.casefold() != LAB_MAILBOX_ADDRESS:
        raise WriteAuthorizationDenied("email_lab_mailbox_mismatch")
    return _resolve(domain, action, mailbox=(remote_id, address))


def _resolve_client_mailbox_operation(domain, remote_id, address, action, *, bind=True):
    """Authorize a client alias mutation against its exact live Core resource.

    The operation is still unavailable unless the host has configured this
    exact account/service/domain/action tuple. This is separate from the
    synthetic-only Superadmin lab resolver below.
    """
    if action not in {"alias.create", "alias.delete"}:
        raise WriteAuthorizationDenied("client_operation_not_approved")
    if (not isinstance(domain, str) or not isinstance(address, str)
            or not isinstance(remote_id, str) or not remote_id
            or address.casefold().rsplit("@", 1)[-1] != domain.casefold()):
        raise WriteAuthorizationDenied("email_mailbox_scope_invalid")
    if not has_request_context():
        raise WriteAuthorizationDenied("email_write_request_scope_unavailable")
    context = core.identity.current_account_context(required=False)
    identity = core.identity.current_identity()
    account_id = getattr(context, "access_account_id", None)
    if (identity is None or identity.authenticated is not True
            or identity.role != "client" or not isinstance(account_id, str)
            or not account_id or not core.authorization.has_current_permission("email", "manage")):
        raise WriteAuthorizationDenied("account_context_denied")

    scope = _parse_scope(core.configuration.get("STALWART_WRITE_SCOPE", None),
                         lab_only=False)
    if (scope is None or scope[0] != account_id or scope[2] != domain.casefold()
            or action not in scope[3]):
        raise WriteAuthorizationDenied("email_write_scope_disabled")

    registry = getattr(core, "resource_context", None)
    storage = getattr(core, "plugin_storage", None)
    if registry is None or storage is None:
        raise WriteAuthorizationDenied("core_resource_registry_unavailable")
    try:
        service = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
    except Exception as exc:
        raise WriteAuthorizationDenied("email_service_unavailable") from exc
    if service.service_id != scope[1]:
        raise WriteAuthorizationDenied("email_service_association_changed")
    try:
        owned_services = registry.own_services(permission=LIMIT_PERMISSION, context=context)
    except Exception as exc:
        raise WriteAuthorizationDenied("email_service_unavailable") from exc
    if not any(item.get("id") == service.service_id
               and item.get("service_key") == SERVICE_KEY for item in owned_services):
        raise WriteAuthorizationDenied("email_service_revoked")

    with storage.transaction() as db:
        domain_link = db.execute(
            "SELECT account_id,service_id,association_id,resource_id,state,registry_state "
            "FROM maily_domain_service_links WHERE domain=? COLLATE NOCASE", (domain,)
        ).fetchone()
        mailbox_link = db.execute(
            "SELECT association_id,resource_id,remote_id,address,account_id,service_id,state,registry_state "
            "FROM maily_mailbox_service_links WHERE domain=? COLLATE NOCASE "
            "AND remote_id=? AND address=? COLLATE NOCASE ORDER BY created_at DESC LIMIT 1",
            (domain, remote_id, address),
        ).fetchone()
    if (domain_link is None or domain_link["state"] != "active"
            or domain_link["registry_state"] != "active"
            or domain_link["account_id"] != account_id
            or domain_link["service_id"] != service.service_id
            or mailbox_link is None or mailbox_link["state"] != "active"
            or mailbox_link["registry_state"] != "active"
            or mailbox_link["account_id"] != account_id
            or mailbox_link["service_id"] != service.service_id):
        raise WriteAuthorizationDenied("email_resource_not_associated")

    for resource_id, resource_type in ((domain_link["resource_id"], "maily.domain"),
                                       (mailbox_link["resource_id"], "maily.mailbox")):
        try:
            resource = (registry.get(resource_id, permission=LIMIT_PERMISSION)
                        if isinstance(resource_id, str) and resource_id else None)
            def value(name):
                return (resource.get(name) if isinstance(resource, Mapping)
                        else getattr(resource, name, None))
            allowed = (resource is not None
                       and value("id") == resource_id
                       and value("type") == resource_type
                       and value("account_id") == account_id
                       and value("provider_id") == "maily"
                       and value("service_id") == service.service_id
                       and value("status") == "active"
                       and core.authorization.authorize_resource(
                           LIMIT_PERMISSION, resource_id, resource_type))
        except Exception as exc:
            raise WriteAuthorizationDenied("email_resource_authorization_unavailable") from exc
        if not allowed:
            raise WriteAuthorizationDenied("email_resource_permission_denied")
    result = AuthorizedMailScope(
        context=context, account_id=account_id, service_id=service.service_id,
        domain=domain.casefold(), domain_association_id=domain_link["association_id"],
        domain_resource_id=domain_link["resource_id"],
        mailbox_association_id=mailbox_link["association_id"],
        mailbox_resource_id=mailbox_link["resource_id"],
        mailbox_remote_id=mailbox_link["remote_id"],
        mailbox_address=mailbox_link["address"])
    if bind:
        expected = (result.account_id, result.service_id, result.domain,
                    result.domain_association_id, result.domain_resource_id,
                    result.mailbox_association_id, result.mailbox_resource_id,
                    result.mailbox_remote_id, result.mailbox_address)

        def revalidate():
            fresh = _resolve_client_mailbox_operation(
                domain, remote_id, address, action, bind=False)
            current = (fresh.account_id, fresh.service_id, fresh.domain,
                       fresh.domain_association_id, fresh.domain_resource_id,
                       fresh.mailbox_association_id, fresh.mailbox_resource_id,
                       fresh.mailbox_remote_id, fresh.mailbox_address)
            return current == expected

        _bind_request_write(result, action, revalidate=revalidate)
    return result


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
