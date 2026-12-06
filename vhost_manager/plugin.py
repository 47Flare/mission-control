"""Atlas lifecycle and host-approved read-only assistant action registration."""

from __future__ import annotations

from collections.abc import Mapping
from hashlib import sha256

from .discovery import DiscoveryEngine

ACTION_ID = "discover_configuration"
PERMISSION = "vhost-manager:discover"
SNAPSHOT_PORT = "vhost-manager.snapshot-provider"
SUPPORTED_FORMATS = ("apache", "caddyfile", "nginx", "phpfpm")


def _action_result(result):
    """Return a bounded, structured result without source paths or raw config."""
    limit = 100

    def bounded(rows):
        return list(rows[:limit]), len(rows) > limit

    web_servers, web_servers_truncated = bounded([
        {"type": item.server_type,
         "configuration_state": item.configuration_state,
         "service_state": item.service_state}
        for item in result.web_servers
    ])
    virtual_host_rows = []
    for item in result.virtual_hosts:
        hostnames, hostnames_truncated = bounded(sorted({name.value for name in item.names}))
        listeners, listeners_truncated = bounded(
            sorted({endpoint.listener for endpoint in item.endpoints}))
        upstreams, upstreams_truncated = bounded(
            sorted({upstream.destination for upstream in item.upstreams}))
        virtual_host_rows.append({
            "server_type": item.server_type,
            "hostnames": hostnames,
            "listeners": listeners,
            "upstreams": upstreams,
            "conditional": item.conditional,
            "tls_configured": item.tls_configured,
            "truncated": {
                "hostnames": hostnames_truncated,
                "listeners": listeners_truncated,
                "upstreams": upstreams_truncated,
            },
        })
    virtual_hosts, virtual_hosts_truncated = bounded(virtual_host_rows)
    runtimes, runtimes_truncated = bounded([
        {"manager": item.manager, "version": item.version, "pool": item.pool,
         "listener": item.listener}
        for item in result.runtimes
    ])
    relations, relations_truncated = bounded([
        {"relation": item.relation, "state": item.state,
         "resolved": item.target_id is not None}
        for item in result.relations
    ])
    diagnostics, diagnostics_truncated = bounded([
        {"code": item.code, "severity": item.severity}
        for item in result.diagnostics
    ])
    return {
        "config_format": result.config_format,
        "fingerprint": result.fingerprint,
        "web_servers": web_servers,
        "virtual_hosts": virtual_hosts,
        "runtimes": runtimes,
        "relations": relations,
        "diagnostics": diagnostics,
        "truncated": {
            "web_servers": web_servers_truncated,
            "virtual_hosts": virtual_hosts_truncated,
            "runtimes": runtimes_truncated,
            "relations": relations_truncated,
            "diagnostics": diagnostics_truncated,
        },
    }


def _discover_configuration_handler(resources, provider, services):
    def discover_configuration(*, parameters, principal, resource_id,
                               idempotency_key, client=None,
                               assistant_action_context=None):
        # OAuth action context is host-minted, action-bound, and valid only
        # while this approved handler is running. Do not trust model arguments
        # or the broker's detached principal as an authorization source.
        # Core AssistantActionContext v1 is explicitly injected into the
        # handler. The service-view lookup remains a compatibility path for
        # the earlier local PluginActionContext candidate.
        action_context = (assistant_action_context if assistant_action_context is not None
                          else getattr(services, "assistant_action_context", None))
        if (not isinstance(resource_id, str) or not isinstance(parameters, Mapping)
                or not _action_context_authorizes(action_context, resource_id)):
            raise RuntimeError("assistant_action_context_unavailable")
        if resources is None:
            raise RuntimeError("server_resource_unavailable")
        resource = resources.get(resource_id, permission=PERMISSION,
                                 context=action_context.client)
        if (resource is None or getattr(resource, "type", None) != "server"
                or getattr(resource, "status", None) != "active"):
            raise RuntimeError("server_resource_unavailable")
        if not callable(getattr(provider, "read_snapshot", None)):
            raise RuntimeError("snapshot_provider_unavailable")

        _audit_resource_read(services, action_context, resource_id, "started")

        config_format = parameters.get("config_format")
        if config_format not in SUPPORTED_FORMATS:
            raise ValueError("config_format_invalid")

        # The host-owned provider receives an opaque Registry resource ID, not
        # a caller-selected server/path/command. Its returned snapshot must use
        # that ID as server_ref and pass DiscoveryEngine snapshot validation.
        result = DiscoveryEngine(provider).discover(
            resource_id, formats=(config_format,))
        # Discard data if membership, grant, resource, action lease, or active
        # account changed while the provider was reading the snapshot.
        if not _action_context_authorizes(action_context, resource_id):
            raise RuntimeError("assistant_action_authorization_revoked")
        output = _action_result(result)
        _audit_resource_read(services, action_context, resource_id, "completed")
        return output

    return discover_configuration


def _audit_resource_read(services, action_context, resource_id, phase):
    audit = getattr(services, "audit", None)
    emit = getattr(audit, "emit", None)
    if not callable(emit):
        raise RuntimeError("assistant_action_resource_audit_unavailable")
    # Domain-separated digest: never place the Core resource ID in plugin audit.
    resource_hash = sha256(
        ("47flare:vhost-manager:server:" + resource_id).encode("utf-8", "strict")
    ).hexdigest()
    emit("assistant_action_resource_read_" + phase, {
        "category": "operations",
        "result": "recorded",
        "metadata": {
            "resource_type": "server",
            "resource_hash": resource_hash,
            "operation": "discover_configuration",
            "permission": PERMISSION,
        },
    }, context=action_context.client)


def _action_context_authorizes(action_context, resource_id):
    if action_context is None:
        return False
    try:
        client = getattr(action_context, "client", None)
        account_id = getattr(client, "access_account_id", None)
        require_current = getattr(action_context, "require_current", None)
        resource_refs = getattr(action_context, "resource_refs", ())
        if (getattr(action_context, "plugin_id", None) != "vhost-manager"
                or getattr(action_context, "action_id", None)
                != "vhost-manager.discover_configuration"
                or getattr(action_context, "capability", None) != PERMISSION
                or getattr(action_context, "scope", "resource") != "resource"
                or getattr(action_context, "service_key", None) is not None
                or getattr(action_context, "resource_type", "server") != "server"
                or getattr(action_context, "resource_id", resource_id) != resource_id
                or not isinstance(account_id, str) or not account_id
                or ("server", resource_id) not in resource_refs
                or (not callable(require_current)
                    and ("account", account_id) not in resource_refs)
                or (not callable(require_current)
                    and not callable(getattr(action_context, "authorize", None)))):
            return False
        # In AssistantActionContext v1, Core revalidates the action permission,
        # account, resource, OAuth grant, policy and lease inside require_current.
        # The older PluginActionContext candidate exposes a scoped authorize API.
        if callable(require_current) and require_current() is not True:
            return False
        if callable(getattr(action_context, "authorize", None)):
            from core.contracts import AuthorizationRequest
            decision = action_context.authorize(AuthorizationRequest(
                identity=action_context.identity, permission=PERMISSION,
                client=client, resource_id=resource_id, resource_type="server"))
            return getattr(decision, "allowed", False) is True
        return True
    except Exception:
        return False


class VHostManagerPlugin:
    def register(self, _context):
        services = getattr(_context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services is not None else {}
        resources = getattr(_context, "resources", None)
        provider = ports.get(SNAPSHOT_PORT) if isinstance(ports, Mapping) else None
        return _context.register_assistant_action(
            ACTION_ID, _discover_configuration_handler(resources, provider, services))

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def create_plugin():
    return VHostManagerPlugin()
