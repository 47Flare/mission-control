"""Assistant action handlers for Domain Watcher.

Handlers reuse the plugin's domain and monitor services. Core remains the
authority for action discovery, account context, permissions and confirmation.
"""
from __future__ import annotations

from urllib.parse import urlsplit


class DomainActionUnavailable(RuntimeError):
    """The selected account or resource is no longer available."""


def build_assistant_action_handlers(*, repository, monitor_service, resources,
                                    services, emit_event):
    """Build handlers over plugin-owned stores and the live Core action scope."""

    def active_context(action_id):
        action_context = getattr(services, "assistant_action_context", None)
        client = getattr(action_context, "client", None)
        if (action_context is None or action_context.plugin_id != "domain-watcher"
                or action_context.action_id != action_id or client is None
                or not isinstance(action_context.service_id, str)
                or not action_context.service_id):
            raise DomainActionUnavailable("authorized account context unavailable")
        return action_context, client

    def authorized_domain(resource_ref, action_id):
        action_context, client = active_context(action_id)
        resource = resources.get(resource_ref, permission="domain-watcher:view")
        if (resource is None or resource.type != "domain"
                or resource.account_id != client.access_account_id
                or resource.service_id != action_context.service_id
                or resource.status != "active"):
            raise DomainActionUnavailable("domain unavailable")
        # Registry external_ref is intentionally not exposed by the read view.
        # Resolve the local domain only from rows belonging to the selected account.
        matches = [domain for domain in repository.list_domains(client.access_account_id)
                   if domain.account_id == client.access_account_id
                   and not domain.archived
                   and (repository.get_state("resource-domain:" + domain.id) or {}).get(
                       "resource_id") == resource.id]
        if len(matches) != 1:
            raise DomainActionUnavailable("domain unavailable")
        domain = matches[0]
        if not action_context.authorize_permission(
                "domain-watcher:view", action_context.service_id):
            raise DomainActionUnavailable("domain authorization unavailable")
        return action_context, client, resource, domain

    def selected_domain_ref(parameters, resource_id):
        parameter_ref = parameters.get("domain_ref")
        if (resource_id is not None and parameter_ref is not None
                and resource_id != parameter_ref):
            raise DomainActionUnavailable("domain reference binding mismatch")
        return resource_id or parameter_ref

    def list_domains(parameters, principal, client, resource_id, idempotency_key):
        action_id = "domain-watcher.domains.list"
        action_context, client = active_context(action_id)
        if client.access_account_id != action_context.client.access_account_id:
            raise DomainActionUnavailable("selected account changed")
        if not action_context.authorize_permission(
                "domain-watcher:view", action_context.service_id):
            raise DomainActionUnavailable("domain authorization unavailable")
        limit = parameters.get("limit", 50)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("domain result limit is invalid")
        rows = []
        # Core supplies a bounded, typed set of currently authorized refs for
        # this selected account. Never discover globally in the plugin.
        for resource_type, ref in action_context.resource_refs:
            if resource_type != "domain":
                continue
            resource = resources.get(ref, permission="domain-watcher:view")
            if (resource is None or resource.type != "domain"
                    or resource.account_id != client.access_account_id
                    or resource.service_id != action_context.service_id
                    or resource.status != "active"):
                continue
            domain = next((row for row in repository.list_domains(client.access_account_id)
                           if not row.archived and row.account_id == client.access_account_id
                           and (repository.get_state("resource-domain:" + row.id) or {}).get(
                               "resource_id") == resource.id), None)
            if domain is None:
                continue
            rows.append({"domain_ref": resource.id, "name": domain.name,
                         "verified": domain.verified,
                         "status": "verified" if domain.verified else "pending_verification"})
            if len(rows) >= limit:
                break
        return {"domains": rows}

    def get_domain(parameters, principal, client, resource_id, idempotency_key):
        action_id = "domain-watcher.domain.get"
        ref = selected_domain_ref(parameters, resource_id)
        _action_context, _client, resource, domain = authorized_domain(ref, action_id)
        return {"domain_ref": resource.id, "name": domain.name,
                "verified": domain.verified,
                "status": "verified" if domain.verified else "pending_verification"}

    def list_monitors(parameters, principal, client, resource_id, idempotency_key):
        action_id = "domain-watcher.monitors.list"
        action_context, client = active_context(action_id)
        if resource_id is not None:
            raise DomainActionUnavailable("account-scoped monitor listing takes no selectors")
        limit = parameters.get("limit", 50)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("monitor result limit is invalid")
        if not action_context.authorize_permission(
                "domain-watcher:view", action_context.service_id):
            raise DomainActionUnavailable("domain authorization unavailable")
        list_for_domain = getattr(monitor_service.repo, "list_monitors_for_domain", None)
        if not callable(list_for_domain):
            raise DomainActionUnavailable("scoped monitor lookup unavailable")
        monitors = []
        for resource_type, ref in action_context.resource_refs:
            if resource_type != "domain":
                continue
            _ctx, _client, resource, domain = authorized_domain(ref, action_id)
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
        action_context, _client, resource, domain = authorized_domain(
            selected_domain_ref(parameters, resource_id), action_id)
        if not action_context.authorize_permission(
                "domain-watcher:manage", action_context.service_id):
            raise DomainActionUnavailable("monitor authorization unavailable")
        if not domain.verified or domain.domain_kind != "customer_associated":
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

    handlers = {
        "domains.list": list_domains,
        "domain.get": get_domain,
    }
    if monitor_service is not None:
        handlers["monitors.list"] = list_monitors
        handlers["monitor.create"] = create_monitor
    return handlers
