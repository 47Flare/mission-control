"""Host-only Resource Registry projection for trusted external brokers.

This adapter is deliberately not part of ``PluginContext`` or the public
plugin SDK. It accepts only claims already redeemed and validated by the
Application Gateway host, rechecks the current Registry row, and returns a
host-configured metadata projection. Resource IDs and metadata are never
accepted from an upstream/browser request.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping
import re


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_META_KEY = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


@dataclass(frozen=True)
class ResourceMetadataScope:
    plugin_id: str
    resource_type: str
    metadata_keys: tuple[str, ...]
    required_metadata_keys: tuple[str, ...] = ()

    def __post_init__(self):
        if any(not isinstance(value, str) or not _ID.fullmatch(value)
               for value in (self.plugin_id, self.resource_type)):
            raise ValueError("gateway_resource_scope_invalid")
        for collection in (self.metadata_keys, self.required_metadata_keys):
            if (not isinstance(collection, tuple)
                    or any(not isinstance(key, str) or not _META_KEY.fullmatch(key)
                           for key in collection)
                    or len(collection) != len(set(collection))):
                raise ValueError("gateway_resource_scope_invalid")
        if (not self.metadata_keys
                or not set(self.required_metadata_keys).issubset(self.metadata_keys)):
            raise ValueError("gateway_resource_scope_invalid")


class HostResourceMetadataResolver:
    """Resolve only exact, current account/service/resource tuples.

    ``active_plugin`` must consult the live Plugin Manager state. The
    projection is set by the host for a known broker target; callers cannot
    expand metadata keys per request.
    """

    def __init__(self, registry, *, scope: ResourceMetadataScope, active_plugin):
        method = getattr(registry, "resolve_active_resource_metadata", None)
        if not callable(method) or not callable(active_plugin):
            raise TypeError("host_resource_registry_adapter_required")
        if not isinstance(scope, ResourceMetadataScope):
            raise TypeError("host_resource_scope_required")
        self._registry = registry
        self._scope = scope
        self._active_plugin = active_plugin

    def __call__(self, account_id: str, resource_id: str, service_id: str):
        if any(not isinstance(value, str) or not _ID.fullmatch(value)
               for value in (account_id, resource_id, service_id)):
            return None
        metadata = self._registry.resolve_active_resource_metadata(
            account_id=account_id, plugin_id=self._scope.plugin_id,
            service_id=service_id, resource_type=self._scope.resource_type,
            resource_id=resource_id, active_plugin=self._active_plugin,
            allowed_metadata_keys=self._scope.metadata_keys)
        if (not isinstance(metadata, Mapping)
                or not set(self._scope.required_metadata_keys).issubset(metadata)):
            return None
        return {
            "account_id": account_id,
            "resource_id": resource_id,
            "service_id": service_id,
            "resource_type": self._scope.resource_type,
            "status": "active",
            **dict(metadata),
        }


__all__ = ["HostResourceMetadataResolver", "ResourceMetadataScope"]
