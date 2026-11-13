"""Host adapter that revokes durable Core grants when a plugin is removed."""
from __future__ import annotations

class SQLitePluginPermissionLifecycle:
    """Map host-approved plugin IDs to manifest-declared permission names."""

    def __init__(self, administration_store, sources):
        if not callable(getattr(administration_store, "revoke_plugin_permission_grants", None)):
            raise ValueError("Core administration permission store is required")
        if not isinstance(sources, (tuple, list)):
            raise ValueError("host-owned plugin source list is required")
        catalog = {}
        for source in sources:
            manifest = getattr(source, "manifest", None)
            plugin_id = getattr(manifest, "name", None)
            permissions = getattr(manifest, "permissions", None)
            if (not isinstance(plugin_id, str) or not isinstance(permissions, tuple)
                    or plugin_id in catalog):
                raise ValueError("invalid host plugin permission catalog")
            catalog[plugin_id] = permissions
        self._store = administration_store
        self._catalog = catalog

    def revoke_plugin_permissions(self, plugin_id: str, actor_ref: str) -> None:
        if plugin_id not in self._catalog:
            raise ValueError("plugin is not in the host permission catalog")
        if not self._catalog[plugin_id]:
            raise ValueError("plugin permissions are absent from the approved manifest")
        self._store.revoke_plugin_permission_grants(self._catalog[plugin_id], actor_ref)
