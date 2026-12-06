"""Fail-closed Core authorization and per-resource Stalwart write scope."""
from __future__ import annotations

import json
import re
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


# Granular action names bound to the existing Stalwart adapter request gate.
# Browser flows still require the M6.3 named lab scope; assistant flows require
# a live Core PluginActionContext grant for the exact account and resource.
LAB_WRITE_ACTIONS = frozenset({
    "domain.create", "mailbox.create", "mailbox.quota", "mailbox.password",
    "mailbox.suspend", "mailbox.reactivate", "mailbox.delete",
    "alias.create", "alias.delete",
})
LAB_ACCOUNT_NAME = "Maily Laboratory 20261118"
LAB_DOMAIN = "meireles.47flare.com"
LAB_MAILBOX_ADDRESS = "maily-test@meireles.47flare.com"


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
            or domain.casefold() != LAB_DOMAIN
            or any(not isinstance(item, str) or len(item) > 64 for item in operations)):
        return None
    actions = frozenset(operations)
    if not actions or not actions.issubset(LAB_WRITE_ACTIONS):
        return None
    return account_id, service_id, domain.casefold(), actions


def _bind_request_write(scope, action):
    """Bind a validated authorization to this request only."""
    if action not in LAB_WRITE_ACTIONS or not has_request_context():
        raise WriteAuthorizationDenied("email_write_request_scope_unavailable")
    g.maily_authorized_write = (scope.account_id, scope.service_id,
                                scope.domain.casefold(), action,
                                scope.mailbox_remote_id, scope.mailbox_address)


def request_write_authorized(action, *, domain=None, mailbox_remote_id=None):
    """True only after a Core-authorized operation has been revalidated."""
    if not has_request_context():
        return False
    bound = getattr(g, "maily_authorized_write", None)
    if not isinstance(bound, tuple) or len(bound) != 6 or bound[3] != action:
        return False
    if not isinstance(domain, str) or bound[2] != domain.casefold():
        return False
    return bound[4] is None or bound[4] == mailbox_remote_id


def write_scope_enabled(action: str, *, account_id: str, service_id: str,
                        domain: str) -> bool:
    """Require an exact server-side allowlist entry and the action-specific gate."""
    raw = core.configuration.get("STALWART_WRITE_SCOPE", None)
    parsed = _parse_scope(raw)
    return bool(parsed and parsed[0] == account_id and parsed[1] == service_id
                and parsed[2] == domain.casefold() and action in parsed[3])


def configured_write_scope(action):
    """Return the validated configured scope for safe, action-specific UI hints."""
    parsed = _parse_scope(core.configuration.get("STALWART_WRITE_SCOPE", None))
    return parsed if parsed and action in parsed[3] else None


_ASSISTANT_ACTION_IDS = {
    "mailbox.quota": "mailbox.quota",
    "mailbox.suspend": "mailbox.suspend",
    "mailbox.reactivate": "mailbox.reactivate",
    "mailbox.alias.create": "alias.create",
    "mailbox.alias.delete": "alias.delete",
    "mailbox.delete": "mailbox.delete",
}


def _require_action_context(action_context, *, action_id, resource_id,
                            service_id=None, client=None):
    """Validate the immutable host lease and ask Core to revalidate it live.

    The context is supplied only as an Assistant Action handler kwarg. Maily
    never resolves it from PluginServices, request globals, or plugin state.
    """
    if (action_id not in _ASSISTANT_ACTION_IDS
            or not isinstance(resource_id, str) or not resource_id
            or action_context is None):
        raise WriteAuthorizationDenied("assistant_action_context_unavailable")
    action_name = "maily." + action_id
    required = {
        "plugin_id": "maily",
        "action_id": action_name,
        "action_version": "1.0.0",
        "capability": LIMIT_PERMISSION,
        "resource_type": "maily.mailbox",
        "resource_id": resource_id,
    }
    for field, expected in required.items():
        if getattr(action_context, field, None) != expected:
            raise WriteAuthorizationDenied("assistant_action_context_denied")
    if client is not None and getattr(action_context, "client", None) != client:
        raise WriteAuthorizationDenied("assistant_action_context_denied")
    bound_service = getattr(action_context, "service_id", None)
    if (not isinstance(bound_service, str) or not bound_service
            or service_id is not None and bound_service != service_id):
        raise WriteAuthorizationDenied("assistant_action_context_denied")
    require_current = getattr(action_context, "require_current", None)
    if not callable(require_current):
        raise WriteAuthorizationDenied("assistant_action_context_unavailable")
    try:
        # Host method raises on expiry, revocation, mismatch or unavailable Core
        # policy. Do not interpret truthy plugin data as an authorization result.
        require_current()
    except Exception:
        raise WriteAuthorizationDenied("assistant_action_context_denied") from None
    return action_context


def host_action_context(action_context, action_id, resource_id, client,
                        *, service_id=None):
    """Revalidate the call-scoped Core lease for this exact Maily write."""
    return _require_action_context(
        action_context, action_id=action_id, resource_id=resource_id,
        service_id=service_id, client=client)


def _account_context(account_id, action_context=None):
    if action_context is not None:
        client = getattr(action_context, "client", None)
        if getattr(client, "access_account_id", None) != account_id:
            raise WriteAuthorizationDenied("assistant_action_context_denied")
        return client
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


def owned_resource_is_active(registry, resource_id, *, context, connection=None,
                             assistant_action_id=None, resource_type=None,
                             assistant_action_context=None):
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
    if assistant_action_context is not None:
        if assistant_action_id is None or resource_type not in {
                "maily.domain", "maily.mailbox"}:
            return False
        # A mailbox action lease authorizes its canonical mailbox ref. The
        # mailbox's active private association binds it to this domain; do not
        # widen the Core grant to a second, caller-selected resource.
        if resource_type == "maily.mailbox":
            return getattr(assistant_action_context, "resource_id", None) == resource_id
        return resource_type == "maily.domain"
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


def _resolve(domain, action, *, mailbox=None, assistant_action_context=None):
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
        context = _account_context(account_id, assistant_action_context)
        action_context = assistant_action_context
        action_id = next((candidate for candidate, operation in
                          _ASSISTANT_ACTION_IDS.items() if operation == action), None)
        if action_context is not None and action_id is None:
            raise WriteAuthorizationDenied("assistant_action_not_supported")
        if action_context is None and not _is_maily_lab_account(account_id):
            raise WriteAuthorizationDenied("email_lab_account_mismatch")
        service = service_snapshot(core, permission=LIMIT_PERMISSION, context=context)
        if service.service_id != domain_link["service_id"]:
            raise WriteAuthorizationDenied("email_service_association_changed")
        if action_context is not None and (
                service.service_id != getattr(action_context, "service_id", None)
                or getattr(action_context, "client", None) != context):
            raise WriteAuthorizationDenied("assistant_action_service_mismatch")
        if action_context is not None:
            _require_action_context(action_context, action_id=action_id,
                                    resource_id=getattr(action_context, "resource_id", None),
                                    service_id=service.service_id, client=context)
        registry = core.resource_context
        owned = registry.own_services(permission=LIMIT_PERMISSION, context=context)
        if not any(item.get("id") == service.service_id
                   and item.get("service_key") == SERVICE_KEY for item in owned):
            raise WriteAuthorizationDenied("email_service_revoked")
        domain_resource_id = domain_link["resource_id"]
        if not owned_resource_is_active(registry, domain_resource_id,
                                        context=context, connection=db,
                                        assistant_action_id=action_id,
                                        resource_type="maily.domain",
                                        assistant_action_context=action_context):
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
                                            context=context,
                                            assistant_action_id=action_id,
                                            resource_type="maily.mailbox",
                                            assistant_action_context=action_context):
                raise WriteAuthorizationDenied("email_mailbox_resource_revoked")
            mailbox_values = (mailbox_link["association_id"], mailbox_resource_id,
                             mailbox_link["remote_id"], mailbox_link["address"])
        if action_context is not None:
            mailbox_resource_id = mailbox_values[1]
            _require_action_context(action_context, action_id=action_id,
                                    resource_id=mailbox_resource_id,
                                    service_id=service.service_id, client=context)
        else:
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


def authorize_domain_operation(domain, action, *, assistant_action_context=None):
    return _resolve(domain, action,
                    assistant_action_context=assistant_action_context)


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


def authorize_mailbox_operation(domain, remote_id, address, action, *,
                                assistant_action_context=None):
    action_context = assistant_action_context
    if action_context is None:
        if not isinstance(address, str) or address.casefold() != LAB_MAILBOX_ADDRESS:
            raise WriteAuthorizationDenied("email_lab_mailbox_mismatch")
    else:
        expected_action = next((action_id for action_id, operation in
                                _ASSISTANT_ACTION_IDS.items() if operation == action), None)
        if (expected_action is None
                or getattr(action_context, "action_id", None) != "maily." + expected_action):
            raise WriteAuthorizationDenied("assistant_action_context_denied")
    return _resolve(domain, action, mailbox=(remote_id, address),
                    assistant_action_context=action_context)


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
