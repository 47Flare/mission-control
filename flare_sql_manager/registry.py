"""Resource Registry v1 bridge for SQL-owned database resources."""

SERVICE_ID = "sql-manager.sql"
RESOURCE_TYPE = "database"


class DatabaseRegistry:
    def __init__(self, view, account_id, service_id):
        if (view is None or not isinstance(account_id, str) or not account_id
                or not isinstance(service_id, str) or not service_id):
            raise RuntimeError("resource_registry_unavailable")
        self._view = view
        self._account_id = account_id
        self._service_id = service_id

    @classmethod
    def from_context(cls, context, *, permission):
        try:
            view = getattr(context.services, "resources", None)
            resolver = getattr(context.services, "client_context", None)
            client = resolver() if callable(resolver) else None
            account_id = getattr(client, "access_account_id", None)
            resolve_service_id = getattr(view, "resolve_service_id", None)
            if (view is None or not callable(resolve_service_id)
                    or not isinstance(account_id, str) or not account_id):
                return None
            service_id = resolve_service_id(SERVICE_ID, permission=permission)
            if not isinstance(service_id, str) or not service_id:
                return None
            return cls(view, account_id, service_id)
        except Exception:
            return None

    @staticmethod
    def _metadata(record):
        if not isinstance(record, dict):
            raise ValueError("database_metadata_invalid")
        name = record.get("name", record.get("database_name"))
        server_id = record.get("server_id")
        if not isinstance(name, str) or not isinstance(server_id, str) or not server_id:
            raise ValueError("database_metadata_invalid")
        metadata = {"database_name": name, "server_id": server_id,
                    "usage_measurable": record.get("usage_measurable") is True}
        bytes_used = record.get("bytes_used")
        if type(bytes_used) is int and bytes_used >= 0:
            metadata["bytes_used"] = bytes_used
        return metadata

    def register(self, record):
        metadata = self._metadata(record)
        external_ref = f"{metadata['server_id']}:{metadata['database_name']}"
        return self._view.register(self._account_id, self._service_id, RESOURCE_TYPE,
                                   external_ref, metadata)

    def reconcile(self, records, *, permission, server_id=None):
        normalized = [self._metadata(record) for record in records]
        current = {(item["server_id"], item["database_name"]) for item in normalized}
        servers = {item["server_id"] for item in normalized}
        if server_id is None and len(servers) == 1:
            server_id = next(iter(servers))
        stale_servers = {server_id} if isinstance(server_id, str) and server_id else servers
        for item in normalized:
            self.register(item)
        discovered = self._view.discover(RESOURCE_TYPE, permission=permission)
        visible = []
        for resource in discovered:
            if resource.service_id != self._service_id:
                continue
            key = (resource.metadata.get("server_id"),
                   resource.metadata.get("database_name"))
            if key not in current:
                if key[0] in stale_servers and resource.status == "active":
                    self._view.update(resource.id, expected_revision=resource.revision,
                                      status="stale")
                continue
            visible.append({
                "id": resource.id,
                "name": resource.metadata.get("database_name"),
                "server_id": resource.metadata.get("server_id"),
                "status": resource.status,
                "revision": resource.revision,
                "bytes_used": resource.metadata.get("bytes_used"),
                "usage_measurable": resource.metadata.get("usage_measurable", False),
            })
        return sorted(visible, key=lambda item: (item["server_id"], item["name"]))

    def get(self, resource_id, *, permission):
        resource = self._view.get(resource_id, permission=permission)
        if (resource is None or resource.type != RESOURCE_TYPE
                or resource.service_id != self._service_id):
            raise PermissionError("database_resource_not_authorized")
        return resource

    def invalidate(self, resource):
        self._view.invalidate(resource.id, expected_revision=resource.revision)
