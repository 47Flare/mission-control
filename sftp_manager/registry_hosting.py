"""Account-scoped hosting discovery through the Atlas Resource Registry.

The registry is the inventory authority. A separate host-approved resolver may
provide only the operational SFTP target data that the registry intentionally
does not publish (agent server ID, endpoint, pin and opaque hosting reference).
"""
from __future__ import annotations

from collections.abc import Mapping

from .contracts import SftpHosting


_HOSTING_RELATIONS = {
    "server": "servers-manager.server.hosts_hosting",
    "virtual_machine": "servers-manager.virtual_machine.hosts_hosting",
    "container": "servers-manager.container.hosts_hosting",
}


class RegistryHostingResolver:
    """Resolve hostings only from the selected account's approved Registry view."""

    def __init__(self, resources, target_resolver, client_context):
        self.resources = resources
        self.target_resolver = target_resolver
        self.client_context = client_context

    def list_authorized(self, identity, client_id, permission, *, context=None):
        selected_context = context if context is not None else self.client_context()
        if (selected_context is None
                or getattr(selected_context, "access_account_id", None) != client_id):
            return ()
        hostings = self._read("discover", "hosting", permission, selected_context, context)
        if len(hostings) > 1000:
            raise ValueError("hosting_inventory_too_large")
        hosting_by_id = {}
        for resource in hostings:
            if (getattr(resource, "type", None) != "hosting"
                    or getattr(resource, "account_id", None) != client_id
                    or getattr(resource, "status", None) != "active"):
                continue
            hosting_by_id[resource.id] = resource
        if not hosting_by_id:
            return ()

        server_links = {}
        for resource_type, relation_type in _HOSTING_RELATIONS.items():
            servers = self._read("discover", resource_type, permission,
                                 selected_context, context)
            for server in servers:
                if (getattr(server, "type", None) != resource_type
                        or getattr(server, "account_id", None) != client_id
                        or getattr(server, "status", None) != "active"):
                    continue
                for target in self._related(server.id, relation_type, permission,
                                            selected_context, context):
                    if (getattr(target, "type", None) == "hosting"
                            and getattr(target, "account_id", None) == client_id
                            and target.id in hosting_by_id):
                        server_links.setdefault(target.id, server)

        resolved = []
        for hosting_id, resource in hosting_by_id.items():
            server = server_links.get(hosting_id)
            if server is None:
                continue
            metadata = resource.metadata if isinstance(resource.metadata, Mapping) else {}
            server_metadata = server.metadata if isinstance(server.metadata, Mapping) else {}
            target = None
            if self.target_resolver is not None:
                try:
                    target = self.target_resolver.resolve(
                        hosting_id, server.id, client_id)
                except Exception:
                    target = None
            resolved.append(self._to_hosting(
                resource, server, metadata, server_metadata, target))
        return tuple(resolved)

    def list_for_admin(self, context=None):
        # Superadmin reads require the exact Core-issued account context; the
        # Registry validates it and the host-approved scopes on every call.
        context = context or self.client_context()
        if context is None:
            raise PermissionError("selected_account_context_required")
        return self.list_authorized(None, context.access_account_id,
                                    "sftp-manager:view", context=context)

    def resolve(self, client_id, hosting_id, *, permission="sftp-manager:view",
                context=None):
        items = self.list_authorized(None, client_id, permission, context=context)
        return next((item for item in items if item.hosting_id == hosting_id), None)

    def _read(self, method, resource_type, permission, selected_context, explicit):
        reader = getattr(self.resources, method)
        if explicit is not None:
            return reader(resource_type, permission=permission, context=selected_context)
        return reader(resource_type, permission=permission)

    def _related(self, resource_id, relation_type, permission, selected_context,
                 explicit):
        if explicit is not None:
            return self.resources.related(resource_id, relation_type,
                permission=permission, context=selected_context)
        return self.resources.related(resource_id, relation_type,
            permission=permission)

    @staticmethod
    def _to_hosting(resource, server, metadata, server_metadata, target):
        values = target if isinstance(target, Mapping) else {}
        ready = (values.get("management_state") == "ready"
                 and values.get("server_resource_id") == server.id)
        return SftpHosting(
            hosting_id=resource.id,
            client_id=resource.account_id,
            name=metadata.get("name") or "Alojamento",
            primary_domain=None,
            server_id=values.get("server_id") if ready else "",
            server_name=server_metadata.get("name") or "Servidor",
            endpoint=values.get("endpoint") if ready else None,
            port=values.get("port") if ready else None,
            host_key_fingerprint=(values.get("host_key_fingerprint") if ready else None),
            state="ACTIVE",
            management_state="ready" if ready else "not_configured",
            capabilities=frozenset(values.get("capabilities", ())) if ready else frozenset(),
            administrative_ref=(values.get("administrative_ref") if ready else None),
            server_resource_id=server.id,
        )
