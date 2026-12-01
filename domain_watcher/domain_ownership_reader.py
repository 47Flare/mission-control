"""Host-facing Domainer ownership read facade candidate.

Only the trusted Core composition root may construct this context after it has
performed identity, account, permission, service and plugin-active checks.
It is not a request DTO and is never populated from user JSON.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class DomainOwnershipReadError(RuntimeError):
    pass


@dataclass(frozen=True)
class HostAuthorizedDomainContext:
    account_id: str | None
    caller_plugin_id: str
    role: str
    authorization_checked: bool
    service_active: bool
    plugin_active: bool


class DomainOwnershipReadFacade:
    """Account-scoped provider interface for a Core-owned compatibility facade."""

    ALLOWED_CALLERS = frozenset({"domain-watcher", "maily"})

    def __init__(self, repository):
        self.repo = repository

    def list_domains(self, context: HostAuthorizedDomainContext, *, limit=50):
        self._validate(context, limit)
        if context.role == "superadmin" and context.account_id is None:
            domains = self.repo.list_domains()
        else:
            domains = self.repo.list_domains(context.account_id)
        output = []
        for domain in domains:
            if domain.archived:
                continue
            if context.role == "client" and domain.account_id != context.account_id:
                continue
            service_links = (self.repo.get_state("domain-services:" + domain.id) or {}).get("links")
            if service_links is None:
                primary = self.repo.get_state("resource-domain:" + domain.id) or {}
                service_links = ([{"plugin_id": "domain-watcher", "resource_type": "domain",
                    "resource_id": primary.get("resource_id"), "state": primary.get("status", "active")}]
                    if primary.get("resource_id") else [])
            service_links = tuple(item for item in service_links
                if (context.role == "superadmin" or item.get("plugin_id") == context.caller_plugin_id)
                and item.get("state") == "active")
            if context.role == "client" and not service_links:
                continue
            ownership = self.repo.get_state("domain-ownership-meta:" + domain.id) or {}
            output.append({"id": domain.id, "domain": domain.name,
                "state": ownership.get("state", "active" if domain.verified else "pending_verification"),
                "verification_method": ownership.get("verification_method"),
                "verified_at": ownership.get("verified_at"),
                "services": tuple({"plugin_id": item["plugin_id"],
                    "resource_type": item["resource_type"],
                    "resource_id": item["resource_id"]} for item in service_links)})
            if len(output) >= limit:
                break
        return tuple(output)

    def get_domain(self, domain_id: str, context: HostAuthorizedDomainContext):
        self._validate(context, 1)
        domain = self.repo.get_domain(domain_id)
        if domain is None or domain.archived:
            return None
        if context.account_id is not None and domain.account_id != context.account_id:
            return None
        if context.role == "client":
            visible = self.list_domains(context)
            return next((row for row in visible if row["id"] == domain_id), None)
        ownership = self.repo.get_state("domain-ownership-meta:" + domain.id) or {}
        links = (self.repo.get_state("domain-services:" + domain.id) or {}).get("links")
        if links is None:
            primary = self.repo.get_state("resource-domain:" + domain.id) or {}
            links = ([{"plugin_id": "domain-watcher", "resource_type": "domain",
                "resource_id": primary.get("resource_id"), "state": primary.get("status", "active")}]
                if primary.get("resource_id") else [])
        links = tuple(item for item in links
            if (context.role == "superadmin" or item.get("plugin_id") == context.caller_plugin_id)
            and item.get("state") == "active")
        if context.role == "client" and not links:
            return None
        return {"id": domain.id, "domain": domain.name,
            "state": ownership.get("state", "active" if domain.verified else "pending_verification"),
            "verification_method": ownership.get("verification_method"),
            "verified_at": ownership.get("verified_at"),
            "services": tuple({"plugin_id": item["plugin_id"],
                "resource_type": item["resource_type"], "resource_id": item["resource_id"]}
                for item in links)}

    @classmethod
    def _validate(cls, context: HostAuthorizedDomainContext, limit: int):
        if not isinstance(context, HostAuthorizedDomainContext):
            raise DomainOwnershipReadError("host_context_required")
        if (context.authorization_checked is not True or context.service_active is not True
                or context.plugin_active is not True):
            raise DomainOwnershipReadError("host_authorization_incomplete")
        if context.caller_plugin_id not in cls.ALLOWED_CALLERS:
            raise DomainOwnershipReadError("caller_plugin_not_supported")
        if context.role not in {"client", "superadmin"}:
            raise DomainOwnershipReadError("identity_not_supported")
        if context.role == "client" and not context.account_id:
            raise DomainOwnershipReadError("account_context_required")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise DomainOwnershipReadError("domain_list_limit_invalid")
