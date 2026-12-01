"""Atlas lifecycle and host-approved read-only assistant action registration."""

from __future__ import annotations

from collections.abc import Mapping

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


def _discover_configuration_handler(resources, provider):
    def discover_configuration(*, parameters, principal, resource_id, idempotency_key):
        # Core broker owns identity, account, permission, and resource checks.
        # Repeat the registry lookup at the plugin boundary before using a port.
        if (resources is None or not isinstance(resource_id, str)
                or not isinstance(parameters, Mapping)):
            raise RuntimeError("discovery_context_unavailable")
        resource = resources.get(resource_id, permission=PERMISSION)
        if resource is None or getattr(resource, "type", None) != "server":
            raise RuntimeError("server_resource_unavailable")
        if not callable(getattr(provider, "read_snapshot", None)):
            raise RuntimeError("snapshot_provider_unavailable")

        config_format = parameters.get("config_format")
        if config_format not in SUPPORTED_FORMATS:
            raise ValueError("config_format_invalid")

        # The host-owned provider receives an opaque Registry resource ID, not
        # a caller-selected server/path/command. Its returned snapshot must use
        # that ID as server_ref and pass DiscoveryEngine snapshot validation.
        result = DiscoveryEngine(provider).discover(
            resource_id, formats=(config_format,))
        return _action_result(result)

    return discover_configuration


class VHostManagerPlugin:
    def register(self, _context):
        services = getattr(_context, "services", None)
        ports = getattr(services, "plugin_ports", {}) if services is not None else {}
        resources = getattr(_context, "resources", None)
        provider = ports.get(SNAPSHOT_PORT) if isinstance(ports, Mapping) else None
        return _context.register_assistant_action(
            ACTION_ID, _discover_configuration_handler(resources, provider))

    def initialize(self, _context):
        return None

    def shutdown(self, _context):
        return None


def create_plugin():
    return VHostManagerPlugin()
