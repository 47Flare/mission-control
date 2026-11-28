"""Publish explicit Stalwart mailbox measurements through the Core port.

The Resource Registry is the only resource inventory. Maily's private rows are
used only to resolve an already active, explicit association to its canonical
Registry resource ID; provider identifiers and account IDs are never sent to
the Core measurement port.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from collections.abc import Mapping
import re


SERVICE_KEY = "maily.email"
MAILBOX_PERMISSION = "email:view"
_SAFE_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")


def _live_service(resources, context, service_id):
    resolved = resources.resolve_service_id(
        SERVICE_KEY, permission=MAILBOX_PERMISSION, context=context)
    if resolved != service_id:
        return False
    return any(isinstance(item, Mapping) and item.get("id") == service_id
               and item.get("service_key") == SERVICE_KEY
               for item in resources.own_services(
                   permission=MAILBOX_PERMISSION, context=context))


def _safe_code(exc, fallback):
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and _SAFE_CODE.fullmatch(code) else fallback


def _resource_matches(resource, *, resource_id, resource_type, account_id,
                      service_id, domain):
    if resource is None:
        return False
    metadata = getattr(resource, "metadata", None)
    return (getattr(resource, "id", None) == resource_id
            and getattr(resource, "type", None) == resource_type
            and getattr(resource, "provider_id", None) == "maily"
            and getattr(resource, "account_id", None) == account_id
            and getattr(resource, "service_id", None) == service_id
            and getattr(resource, "status", None) == "active"
            and isinstance(metadata, Mapping)
            and str(metadata.get("domain", "")).casefold() == domain.casefold())


def _refresh_explicit_registry_link(*, resources, store, context, account_id,
                                    service_id, link, table, resource_type):
    """Resolve one existing Maily association to its current canonical ID.

    `get` is the read-only freshness check. If Core no longer recognizes the
    stored ID (for example after provider lifecycle reactivation), re-register
    only the already explicit, active association with the stable association
    ID as external reference. Core returns the canonical current resource ID;
    the customer association itself is never created or changed here.
    """
    getter = getattr(resources, "get", None)
    register = getattr(resources, "register", None)
    if not callable(getter) or not callable(register):
        return None, "resource_registry_unavailable", False
    resource_id = link.get("resource_id")
    try:
        current = (getter(resource_id, permission=MAILBOX_PERMISSION, context=context)
                   if isinstance(resource_id, str) and resource_id else None)
    except Exception as exc:
        return None, _safe_code(exc, "resource_registry_lookup_failed"), False

    if current is not None and not _resource_matches(
            current, resource_id=resource_id, resource_type=resource_type,
            account_id=account_id, service_id=service_id, domain=link["domain"]):
        return None, "resource_registry_scope_mismatch", False
    if current is None:
        if not _live_service(resources, context, service_id):
            return None, "email_service_association_changed", False
        try:
            current = register(account_id, service_id, resource_type,
                               link["association_id"], {"domain": link["domain"]})
        except Exception as exc:
            return None, _safe_code(exc, "resource_registry_revalidation_failed"), False
        resource_id = getattr(current, "id", None)
        if not isinstance(resource_id, str) or not _resource_matches(
                current, resource_id=resource_id, resource_type=resource_type,
                account_id=account_id, service_id=service_id, domain=link["domain"]):
            return None, "resource_registry_scope_mismatch", False

    revision = getattr(current, "revision", None)
    if type(revision) is not int or revision < 1:
        return None, "resource_registry_revision_invalid", False
    refreshed = (resource_id != link.get("resource_id")
                 or revision != link.get("resource_revision"))
    if refreshed:
        with store.transaction() as db:
            result = db.execute(
                f"UPDATE {table} SET resource_id=?,resource_revision=? "
                "WHERE association_id=? AND account_id=? AND service_id=? "
                "AND state='active' AND registry_state='active'",
                (resource_id, revision, link["association_id"], account_id, service_id))
            if result.rowcount != 1:
                return None, "maily_association_changed", False
    return {"id": resource_id, "revision": revision}, None, refreshed


def record_mailbox_measurements(*, services, context, service_id, inventory,
                                measured_at=None):
    """Record one explicit read-only measurement per active linked mailbox.

    A missing/invalid remote usage is published as unavailable (never zero).
    Zero is accepted as a valid measured integer. The Core port revalidates
    provider ownership, resource type, active service/account and its host
    allowlist for every record call.
    """
    report = {"status": "unavailable", "attempted": 0, "recorded": 0,
              "unknown": 0, "rejected": 0, "registry_refreshed": 0,
              "reason_code": None}
    port = getattr(services, "customer_storage", None)
    resources = getattr(services, "resource_context", None)
    store = getattr(services, "plugin_storage", None)
    account_id = getattr(context, "access_account_id", None)
    record = getattr(port, "record", None)
    if (not callable(record) or resources is None or store is None
            or not isinstance(account_id, str)
            or not account_id or not isinstance(service_id, str) or not service_id):
        report["reason_code"] = "customer_storage_unavailable"
        return report
    if not _live_service(resources, context, service_id):
        report["reason_code"] = "email_service_association_changed"
        return report

    # Read only Maily-owned explicit links for the account resolved by Core.
    with store.transaction() as db:
        domain_links = [dict(row) for row in db.execute(
            "SELECT domain,association_id,resource_id,resource_revision "
            "FROM maily_domain_service_links "
            "WHERE account_id=? AND service_id=? AND state='active' "
            "AND registry_state='active'", (account_id, service_id)).fetchall()]
        links = [dict(row) for row in db.execute(
            "SELECT association_id,domain,remote_id,address,resource_id,resource_revision "
            "FROM maily_mailbox_service_links WHERE account_id=? AND service_id=? "
            "AND state='active' AND registry_state='active'",
            (account_id, service_id)).fetchall()]
    domains = set()
    for link in domain_links:
        resolved, reason, refreshed = _refresh_explicit_registry_link(
            resources=resources, store=store, context=context,
            account_id=account_id, service_id=service_id, link=link,
            table="maily_domain_service_links", resource_type="maily.domain")
        if resolved is None:
            report["rejected"] += 1
            report["reason_code"] = reason
            continue
        if refreshed:
            report["registry_refreshed"] = report.get("registry_refreshed", 0) + 1
        domains.add(str(link["domain"]).casefold())
    links = [link for link in links
             if str(link["domain"]).casefold() in domains]
    if not links:
        report["status"] = "unavailable" if report["rejected"] else "no_resources"
        report["reason_code"] = report["reason_code"] or "no_active_mailbox_resources"
        return report

    if not _live_service(resources, context, service_id):
        report["reason_code"] = "email_service_association_changed"
        return report

    refreshed_links = []
    for link in links:
        resolved, reason, refreshed = _refresh_explicit_registry_link(
            resources=resources, store=store, context=context,
            account_id=account_id, service_id=service_id, link=link,
            table="maily_mailbox_service_links", resource_type="maily.mailbox")
        if resolved is None:
            report["rejected"] += 1
            report["reason_code"] = reason
            continue
        if refreshed:
            report["registry_refreshed"] = report.get("registry_refreshed", 0) + 1
        link["resource_id"] = resolved["id"]
        link["resource_revision"] = resolved["revision"]
        refreshed_links.append(link)
    links = refreshed_links
    if not links:
        report["status"] = "unavailable" if report["rejected"] else "no_resources"
        report["reason_code"] = report["reason_code"] or "no_active_mailbox_resources"
        return report

    remote = defaultdict(list)
    if isinstance(inventory, Mapping):
        observed = inventory.get("accounts")
        if isinstance(observed, list):
            for item in observed:
                if not isinstance(item, Mapping):
                    continue
                key = (str(item.get("domain", "")).casefold(),
                       str(item.get("id", item.get("principal_id", ""))),
                       str(item.get("address", item.get("name", ""))).casefold())
                if all(key):
                    remote[key].append(item)

    stamp = measured_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    if not isinstance(stamp, str):
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    seen_resources = set()
    for link in links:
        resource_id = link["resource_id"]
        if resource_id in seen_resources:
            # A canonical resource ID must represent one mailbox measurement.
            report["rejected"] += 1
            report["reason_code"] = "duplicate_registry_resource"
            continue
        seen_resources.add(resource_id)
        report["attempted"] += 1

        # Revalidate service ownership and the explicit association immediately
        # before each ledger write. Core independently revalidates the resource.
        if not _live_service(resources, context, service_id):
            report["rejected"] += 1
            report["reason_code"] = "email_service_association_changed"
            continue
        with store.transaction() as db:
            active = db.execute(
                "SELECT 1 FROM maily_domain_service_links d "
                "JOIN maily_mailbox_service_links m "
                "ON m.domain=d.domain AND m.account_id=d.account_id "
                "AND m.service_id=d.service_id "
                "WHERE d.domain=? COLLATE NOCASE AND d.account_id=? "
                "AND d.service_id=? AND d.state='active' "
                "AND d.registry_state='active' AND m.association_id=? "
                "AND m.remote_id=? AND m.address=? COLLATE NOCASE "
                "AND m.resource_id=? AND m.state='active' "
                "AND m.registry_state='active'",
                (link["domain"], account_id, service_id, link["association_id"],
                 link["remote_id"], link["address"], resource_id)).fetchone()
        if active is None:
            report["rejected"] += 1
            report["reason_code"] = "mailbox_association_changed"
            continue

        key = (str(link["domain"]).casefold(), str(link["remote_id"]),
               str(link["address"]).casefold())
        matches = remote.get(key, ())
        usage = matches[0].get("usedQuota", matches[0].get("used")) if len(matches) == 1 else None
        measured = type(usage) is int and usage >= 0
        assigned = matches[0].get("quota") if len(matches) == 1 else None
        assigned = assigned if type(assigned) is int and assigned >= 0 else None
        try:
            record(resource_id=resource_id,
                   usage_bytes=usage if measured else None,
                   assigned_bytes=assigned,
                   state="measured" if measured else "unavailable",
                   measured_at=stamp)
        except Exception as exc:
            report["rejected"] += 1
            report["reason_code"] = _safe_code(exc, "customer_storage_record_failed")
            continue
        report["recorded"] += 1
        if not measured:
            report["unknown"] += 1

    if report["rejected"]:
        report["status"] = "partial" if report["recorded"] else "unavailable"
    elif report["recorded"] and report["unknown"] == 0:
        report["status"] = "measured"
    elif report["recorded"]:
        report["status"] = "unknown"
    return report
