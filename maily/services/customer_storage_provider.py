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


def record_mailbox_measurements(*, services, context, service_id, inventory,
                                measured_at=None):
    """Record one explicit read-only measurement per active linked mailbox.

    A missing/invalid remote usage is published as unavailable (never zero).
    Zero is accepted as a valid measured integer. The Core port revalidates
    provider ownership, resource type, active service/account and its host
    allowlist for every record call.
    """
    report = {"status": "unavailable", "attempted": 0, "recorded": 0,
              "unknown": 0, "rejected": 0, "reason_code": None}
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
        domains = {str(row["domain"]).casefold() for row in db.execute(
            "SELECT domain FROM maily_domain_service_links "
            "WHERE account_id=? AND service_id=? AND state='active' "
            "AND registry_state='active'", (account_id, service_id)).fetchall()}
        links = [dict(row) for row in db.execute(
            "SELECT association_id,domain,remote_id,address,resource_id "
            "FROM maily_mailbox_service_links WHERE account_id=? AND service_id=? "
            "AND state='active' AND registry_state='active'",
            (account_id, service_id)).fetchall()]
    links = [link for link in links
             if str(link["domain"]).casefold() in domains
             and isinstance(link.get("resource_id"), str)
             and link["resource_id"]]
    if not links:
        report["status"] = "no_resources"
        return report

    if not _live_service(resources, context, service_id):
        report["reason_code"] = "email_service_association_changed"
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
            code = getattr(exc, "code", None)
            if isinstance(code, str) and _SAFE_CODE.fullmatch(code):
                report["reason_code"] = code
            else:
                report["reason_code"] = "customer_storage_record_failed"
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
