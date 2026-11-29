"""Ephemeral Superadmin list projections over JMAP + explicit Core links.

This module does not persist or discover new ownership. The Registry/Service
links returned by the host remain authoritative; unlinked remote rows remain
unassigned and ambiguous cross-account links never contribute storage totals.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping


def _identity_key(row):
    return (str(row.get("domain", "")).casefold(),
            str(row.get("principal_id") or row.get("id") or ""),
            str(row.get("address") or row.get("name") or "").casefold())


def build_admin_lists(*, accounts, services, domain_links, mailbox_links,
                      remote_domains, remote_mailboxes):
    """Build compact Clients/Domains/Mailboxes rows from current read models."""
    account_by_id = {str(item["id"]): item for item in accounts
                     if isinstance(item, Mapping) and item.get("id")}
    service_by_id = {str(item["service_id"]): item for item in services
                     if isinstance(item, Mapping) and item.get("service_id")}
    domain_link_by_name = {}
    for link in domain_links:
        if isinstance(link, Mapping) and link.get("domain"):
            domain_link_by_name[str(link["domain"]).casefold()] = dict(link)

    remote_domains_by_name = {}
    for row in remote_domains:
        if isinstance(row, Mapping) and row.get("name"):
            remote_domains_by_name[str(row["name"]).casefold()] = dict(row)
    remote_mailboxes_by_key = defaultdict(list)
    for row in remote_mailboxes:
        if isinstance(row, Mapping) and all(_identity_key(row)):
            remote_mailboxes_by_key[_identity_key(row)].append(dict(row))

    links_by_key = defaultdict(list)
    active_domain_names = set()
    for link in mailbox_links:
        if (not isinstance(link, Mapping) or link.get("state") != "active"
                or link.get("registry_state") != "active"):
            continue
        key = (str(link.get("domain", "")).casefold(),
               str(link.get("remote_id", "")),
               str(link.get("address", "")).casefold())
        if all(key):
            links_by_key[key].append(dict(link))
            active_domain_names.add(key[0])

    def linked_service(domain):
        link = domain_link_by_name.get(domain)
        service = service_by_id.get(str(link.get("service_id"))) if link else None
        account = account_by_id.get(str(link.get("account_id"))) if link else None
        valid = bool(link and link.get("state") == "active"
                     and link.get("registry_state") == "active"
                     and service and account
                     and str(service.get("account_id")) == str(link.get("account_id")))
        return link, service, account, valid

    mailbox_rows = []
    by_client_service = defaultdict(list)
    all_keys = set(remote_mailboxes_by_key) | set(links_by_key)
    for key in sorted(all_keys):
        matches = remote_mailboxes_by_key.get(key, ())
        linked = links_by_key.get(key, ())
        remote = matches[0] if len(matches) == 1 else None
        link = linked[0] if len(linked) == 1 else None
        ambiguous = len(linked) > 1 or len(matches) > 1
        domain_link, service, account, service_active = linked_service(key[0])
        if link:
            owner_id = str(link.get("account_id", ""))
            service_id = str(link.get("service_id", ""))
            owner = account_by_id.get(owner_id)
            owner_service = service_by_id.get(service_id)
            explicitly_assigned = bool(owner and owner_service
                and str(owner_service.get("account_id")) == owner_id
                and domain_link and domain_link.get("state") == "active"
                and domain_link.get("registry_state") == "active"
                and str(domain_link.get("account_id")) == owner_id
                and str(domain_link.get("service_id")) == service_id
                and link.get("registry_state") == "active")
        else:
            owner_id = service_id = ""
            owner = owner_service = None
            explicitly_assigned = False

        status = (str(remote.get("state") or "not_determined") if remote
                  else "unavailable")
        row = {
            "domain": key[0], "address": key[2], "remote_id": key[1],
            "state": status, "used_bytes": (remote.get("usedQuota", remote.get("used"))
                if remote and type(remote.get("usedQuota", remote.get("used"))) is int
                and remote.get("usedQuota", remote.get("used")) >= 0 else None),
            "quota_bytes": (remote.get("quota") if remote
                and type(remote.get("quota")) is int and remote.get("quota") >= 0 else None),
            "account_id": owner_id if explicitly_assigned else "",
            "client_name": owner.get("name") if explicitly_assigned else None,
            "service_id": service_id if explicitly_assigned else "",
            "service_name": owner_service.get("service_name") if explicitly_assigned else None,
            "association_state": ("ambiguous" if ambiguous else
                "active" if explicitly_assigned else
                "unavailable" if link else "unassigned"),
            "remote_available": bool(remote),
            "server": "stalwart",
        }
        mailbox_rows.append(row)
        if explicitly_assigned:
            by_client_service[(owner_id, service_id)].append(row)

    domain_names = set(remote_domains_by_name) | set(domain_link_by_name) | active_domain_names
    domain_rows = []
    for domain in sorted(domain_names):
        link, service, account, valid = linked_service(domain)
        linked_mailboxes = [row for row in mailbox_rows
                            if row["domain"] == domain and row["account_id"]]
        remote_mailboxes = [row for row in mailbox_rows
                            if row["domain"] == domain and row["remote_available"]]
        observed = remote_domains_by_name.get(domain)
        if observed and valid:
            state = "active"
        elif observed and link and link.get("state") == "active":
            state = "association_unavailable"
        elif observed:
            state = "unassigned"
        else:
            state = "unavailable"
        remote_state = ("active" if observed and observed.get("enable") is True
                        else "suspended" if observed and observed.get("enable") is False
                        else "not_determined")
        domain_rows.append({
            "domain": domain, "account_id": link.get("account_id", "") if link else "",
            "client_name": account.get("name") if valid else None,
            "service_id": link.get("service_id", "") if link else "",
            "service_name": service.get("service_name") if valid else None,
            "mailbox_count": len(remote_mailboxes),
            "associated_mailbox_count": len(linked_mailboxes),
            "used_bytes": _sum_known(linked_mailboxes, "used_bytes"),
            "allocated_bytes": _sum_known(linked_mailboxes, "quota_bytes"),
            "state": state, "remote_state": remote_state, "server": "stalwart",
        })

    client_rows = []
    for service_id, service in sorted(service_by_id.items(),
            key=lambda item: (str(item[1].get("account_name", "")).casefold(), item[0])):
        account_id = str(service.get("account_id", ""))
        account = account_by_id.get(account_id)
        if not account:
            continue
        domains = {domain for domain, link in domain_link_by_name.items()
                   if link.get("state") == "active"
                   and link.get("registry_state") == "active"
                   and link.get("account_id") == account_id
                   and link.get("service_id") == service_id}
        mailboxes = by_client_service.get((account_id, service_id), ())
        # Keep accounts with an explicit domain or mailbox association, even
        # when the remote inventory is temporarily unavailable.
        if not domains and not any(link.get("account_id") == account_id
                                   and link.get("service_id") == service_id
                                   and link.get("registry_state") == "active"
                                   for rows in links_by_key.values() for link in rows):
            continue
        used_bytes = _sum_known(mailboxes, "used_bytes")
        allocated_bytes = _sum_known(mailboxes, "quota_bytes")
        mailbox_limit = service.get("mailbox_limit")
        storage_limit = service.get("storage_limit")
        alerts = []
        if type(mailbox_limit) is int and len(mailboxes) > mailbox_limit:
            alerts.append("mailboxes_over_limit")
        if type(storage_limit) is int and type(allocated_bytes) is int \
                and allocated_bytes > storage_limit:
            alerts.append("storage_over_limit")
        if mailboxes and (used_bytes is None or allocated_bytes is None):
            alerts.append("measurement_incomplete")
        client_rows.append({
            "account_id": account_id, "client_name": account.get("name", ""),
            "service_id": service_id, "service_name": service.get("service_name", ""),
            "domain_count": len(domains), "mailbox_count": len(mailboxes),
            "domains": sorted(domains),
            "addresses": sorted(row["address"] for row in mailboxes),
            "used_bytes": used_bytes,
            "allocated_bytes": allocated_bytes,
            "mailbox_limit": mailbox_limit,
            "storage_limit": storage_limit,
            "alerts": alerts,
            "global_storage_bytes": None,
            "core_storage_url": ("/dashboard/admin/core/accounts/" + account_id
                                 + "/infrastructure#customer-storage"),
            "state": "active",
            "server": "stalwart",
        })
    return client_rows, domain_rows, mailbox_rows


def filter_admin_lists(*, view, clients, domains, mailboxes, query="",
                       account_id="", service_id="", domain="", server="all",
                       state="all"):
    """Filter ephemeral rows without changing ownership or source data."""
    view = view if view in {"clients", "domains", "mailboxes"} else "clients"
    query = str(query or "").strip().casefold()
    domain = str(domain or "").strip().casefold()
    state = state if state in {
        "all", "active", "suspended", "unassigned", "associated",
        "association_unavailable", "unavailable", "not_determined", "ambiguous",
    } else "all"
    server = server if server in {"all", "stalwart"} else "all"

    def matches(item, kind):
        if account_id and str(item.get("account_id", "")) != account_id:
            return False
        if service_id and str(item.get("service_id", "")) != service_id:
            return False
        if domain:
            if kind == "clients":
                if domain not in item.get("domains", ()):
                    return False
            elif item.get("domain", "").casefold() != domain:
                return False
        if server != "all" and item.get("server", "stalwart") != server:
            return False
        if state != "all":
            if state in {"associated", "unassigned", "association_unavailable", "ambiguous"}:
                actual = item.get("association_state")
                if kind == "domains":
                    actual = {"active": "associated", "unassigned": "unassigned",
                              "association_unavailable": "association_unavailable"}.get(
                                  item.get("state"), item.get("state"))
                if actual != state:
                    return False
            elif item.get("state") != state:
                return False
        haystack = " ".join(str(item.get(key, "")) for key in (
            "client_name", "service_name", "domain", "address", "state"))
        if kind == "clients":
            haystack += " " + " ".join(item.get("domains", ()))
            haystack += " " + " ".join(item.get("addresses", ()))
        return not query or query in haystack.casefold()

    source = {"clients": clients, "domains": domains, "mailboxes": mailboxes}[view]
    return view, [item for item in source if matches(item, view)]


def _sum_known(rows, field):
    values = [row.get(field) for row in rows]
    if not values or any(type(value) is not int or value < 0 for value in values):
        return None
    return sum(values)
