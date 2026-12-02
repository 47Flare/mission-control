"""Assistant action handlers for Domain Watcher.

Handlers reuse the plugin's domain and monitor services. Core remains the
authority for action discovery, account context, permissions and confirmation.
"""
from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlsplit


class DomainActionUnavailable(RuntimeError):
    """The selected account or resource is no longer available."""


def build_assistant_action_handlers(*, repository, monitor_service, resources,
                                    services, emit_event):
    """Build handlers over plugin-owned stores and Core-scoped Registry ports."""

    def active_context(client):
        resolver = getattr(services, "client_context", None)
        current = resolver() if callable(resolver) else None
        if (client is None or current != client
                or not isinstance(getattr(client, "access_account_id", None), str)
                or not client.access_account_id):
            raise DomainActionUnavailable("authorized account context unavailable")
        return client

    def service_id(client, permission):
        try:
            value = resources.resolve_service_id(
                "domain-watcher.domains", permission=permission, context=client)
        except Exception:
            value = None
        if not isinstance(value, str) or not value:
            raise DomainActionUnavailable("domain service unavailable")
        return value

    def authorized_domain(resource_ref, client, *, permission="domain-watcher:view"):
        client = active_context(client)
        expected_service = service_id(client, permission)
        resource = resources.get(resource_ref, permission=permission, context=client)
        if (resource is None or resource.type != "domain"
                or resource.account_id != client.access_account_id
                or resource.service_id != expected_service
                or resource.status != "active"):
            raise DomainActionUnavailable("domain unavailable")
        # Resolve local details only within the selected account. A destination
        # account edge can read Registry metadata without gaining access to the
        # provider owner's local database row.
        matches = [domain for domain in repository.list_domains(client.access_account_id)
                   if domain.account_id == client.access_account_id
                   and not domain.archived
                   and (repository.get_state("resource-domain:" + domain.id) or {}).get(
                       "resource_id") == resource.id]
        if len(matches) > 1:
            raise DomainActionUnavailable("domain reference is ambiguous")
        return client, resource, matches[0] if matches else None

    def selected_domain_ref(parameters, resource_id):
        parameter_ref = parameters.get("domain_ref")
        if (resource_id is not None and parameter_ref is not None
                and resource_id != parameter_ref):
            raise DomainActionUnavailable("domain reference binding mismatch")
        return resource_id or parameter_ref

    def list_domains(parameters, principal, client, resource_id, idempotency_key):
        action_id = "domain-watcher.domains.list"
        client = active_context(client)
        current_service = service_id(client, "domain-watcher:view")
        limit = parameters.get("limit", 50)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("domain result limit is invalid")
        rows = []
        # Registry discovery is bounded and account/service scoped by Core.
        refs = resources.discover("domain", permission="domain-watcher:view",
                                  context=client, limit=limit,
                                  service_id=current_service)
        for resource in refs:
            if (resource is None or resource.type != "domain"
                    or resource.account_id != client.access_account_id
                    or resource.service_id != current_service
                    or resource.status != "active"):
                continue
            domain = next((row for row in repository.list_domains(client.access_account_id)
                           if not row.archived and row.account_id == client.access_account_id
                           and (repository.get_state("resource-domain:" + row.id) or {}).get(
                               "resource_id") == resource.id), None)
            metadata = getattr(resource, "metadata", {}) or {}
            name = domain.name if domain is not None else metadata.get("fqdn")
            if not isinstance(name, str) or not name:
                continue
            rows.append({"domain_ref": resource.id, "name": name,
                         "status": ("verified" if domain and domain.verified else
                                    "pending_verification" if domain else "associated")})
            if len(rows) >= limit:
                break
        return {"domains": rows}

    def get_domain(parameters, principal, client, resource_id, idempotency_key):
        action_id = "domain-watcher.domain.get"
        ref = selected_domain_ref(parameters, resource_id)
        _client, resource, domain = authorized_domain(ref, client)
        metadata = getattr(resource, "metadata", {}) or {}
        name = domain.name if domain is not None else metadata.get("fqdn")
        if not isinstance(name, str) or not name:
            raise DomainActionUnavailable("domain metadata unavailable")
        return {"domain_ref": resource.id, "name": name,
                "status": ("verified" if domain and domain.verified else
                           "pending_verification" if domain else "associated")}

    def list_monitors(parameters, principal, client, resource_id, idempotency_key):
        action_id = "domain-watcher.monitors.list"
        client = active_context(client)
        if resource_id is not None:
            raise DomainActionUnavailable("account-scoped monitor listing takes no selectors")
        limit = parameters.get("limit", 50)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("monitor result limit is invalid")
        service_id(client, "domain-watcher:view")
        list_for_domain = getattr(monitor_service.repo, "list_monitors_for_domain", None)
        if not callable(list_for_domain):
            raise DomainActionUnavailable("scoped monitor lookup unavailable")
        monitors = []
        refs = resources.discover("domain", permission="domain-watcher:view",
                                  context=client, limit=limit,
                                  service_id=service_id(client, "domain-watcher:view"))
        for resource in refs:
            _ctx, resource, domain = authorized_domain(resource.id, client)
            if domain is None:
                # Account-edge visibility is read-only. Registry metadata can
                # label the domain, but monitor data remains provider-account scoped.
                continue
            for monitor in list_for_domain(domain.id):
                history = monitor_service.repo.results(monitor.id, limit=1)
                latest = history[-1] if history else None
                monitors.append({"domain_ref": resource.id,
                                 "enabled": monitor.enabled,
                                 "interval_seconds": monitor.interval_seconds,
                                 "last_state": latest.state if latest else "unknown",
                                 "last_checked_at": latest.checked_at.isoformat() if latest else ""})
                if len(monitors) >= limit:
                    break
            if len(monitors) >= limit:
                break
        return {"monitors": monitors}

    def create_monitor(parameters, principal, client, resource_id, idempotency_key):
        if monitor_service is None:
            raise DomainActionUnavailable("monitor service unavailable")
        action_id = "domain-watcher.monitor.create"
        _client, resource, domain = authorized_domain(
            selected_domain_ref(parameters, resource_id), client,
            permission="domain-watcher:manage")
        if domain is None or not domain.verified or domain.domain_kind != "customer_associated":
            raise DomainActionUnavailable("verified customer domain required")
        # The model cannot select a destination URL. The existing monitor service
        # validates this derived URL, while the probe engine applies DNS pinning
        # and public-address restrictions before any outbound request.
        url = "https://" + domain.name
        parts = urlsplit(url)
        if parts.hostname != domain.name or parts.path not in {"", "/"}:
            raise DomainActionUnavailable("domain target is invalid")
        monitor = monitor_service.create(
            domain.id, url,
            interval_seconds=parameters.get("interval_seconds", 60),
            timeout_seconds=parameters.get("timeout_seconds", 10),
            accepted_status_min=200, accepted_status_max=399)
        emit_event("domain_watcher.monitor.created", {
            "monitor_id": monitor.id, "domain_id": domain.id,
        }, "monitor-created:" + monitor.id)
        return {"domain_ref": resource.id, "enabled": monitor.enabled,
                "interval_seconds": monitor.interval_seconds, "created": True}

    def associate_domain(parameters, principal, client, resource_id, idempotency_key,
                         resource_account_edge_command=None):
        action_id = "domain-watcher.domain.associate_account"
        if (not isinstance(parameters, Mapping) or set(parameters) != {"domain_ref"}
                or not isinstance(resource_id, str)
                or parameters.get("domain_ref") != resource_id):
            raise DomainActionUnavailable("authorized domain context unavailable")
        authorized_domain(resource_id, client, permission="domain-watcher:admin")
        apply = getattr(resource_account_edge_command, "apply", None)
        if not callable(apply):
            raise DomainActionUnavailable("resource association command unavailable")
        result = apply()
        if (not isinstance(result, Mapping) or set(result) != {"status"}
                or result.get("status") not in {"associated", "already_associated"}):
            raise DomainActionUnavailable("resource association result unavailable")
        return {"status": result["status"]}

    handlers = {
        "domains.list": list_domains,
        "domain.get": get_domain,
        "domain.associate_account": associate_domain,
    }
    if monitor_service is not None:
        handlers["monitors.list"] = list_monitors
        handlers["monitor.create"] = create_monitor
    return handlers
