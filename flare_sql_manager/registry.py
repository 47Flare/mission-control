"""Resource Registry v1 bridge for SQL-owned database resources."""

SERVICE_ID = "sql-manager.sql"
RESOURCE_TYPE = "database"


class DatabaseRegistry:
    def __init__(self, view, account_id, service_id, *, admin_context=None,
                 client_context=None):
        if (view is None or not isinstance(account_id, str) or not account_id
                or not isinstance(service_id, str) or not service_id):
            raise RuntimeError("resource_registry_unavailable")
        self._view = view
        self._account_id = account_id
        self._service_id = service_id
        self._admin_context = admin_context
        self._client_context = client_context

    def _read(self, method, *args, **kwargs):
        authorized_context = self._admin_context or self._client_context
        if authorized_context is not None:
            kwargs["context"] = authorized_context
        return getattr(self._view, method)(*args, **kwargs)

    def _write_context(self):
        if self._admin_context is not None:
            raise PermissionError("superadmin_resource_registry_write_not_supported")

    @classmethod
    def from_context(cls, context, *, permission, admin_context=None,
                     client_context=None):
        try:
            view = getattr(context.services, "resources", None)
            resolver = getattr(context.services, "client_context", None)
            client = (client_context if client_context is not None else
                      resolver() if admin_context is None and callable(resolver) else None)
            if admin_context is not None:
                client = admin_context
            account_id = getattr(client, "access_account_id", None)
            resolve_service_id = getattr(view, "resolve_service_id", None)
            if (view is None or not callable(resolve_service_id)
                    or not isinstance(account_id, str) or not account_id):
                return None
            kwargs = {"permission": permission}
            if admin_context is not None:
                kwargs["context"] = admin_context
            service_id = resolve_service_id(SERVICE_ID, **kwargs)
            if not isinstance(service_id, str) or not service_id:
                return None
            if admin_context is not None and getattr(
                    admin_context, "access_account_id", None) != account_id:
                return None
            return cls(view, account_id, service_id, admin_context=admin_context,
                       client_context=client)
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
        self._write_context()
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
        discovered = self._read("discover", RESOURCE_TYPE, permission=permission)
        if self._admin_context is None:
            for item in normalized:
                self.register(item)
            discovered = self._read("discover", RESOURCE_TYPE, permission=permission)
        visible = []
        for resource in discovered:
            if resource.service_id != self._service_id:
                continue
            key = (resource.metadata.get("server_id"),
                   resource.metadata.get("database_name"))
            if key not in current:
                if (self._admin_context is None and key[0] in stale_servers
                        and resource.status == "active"):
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
                "account_id": resource.account_id,
            })
        return sorted(visible, key=lambda item: (item["server_id"], item["name"]))

    def get(self, resource_id, *, permission):
        resource = self._read("get", resource_id, permission=permission)
        if (resource is None or resource.type != RESOURCE_TYPE
                or resource.account_id != self._account_id
                or resource.service_id != self._service_id
                or resource.status != "active"):
            raise PermissionError("database_resource_not_authorized")
        return resource

    def discover(self, *, permission):
        """Administrative-safe list of Registry records without SQL reconciliation."""
        if self._admin_context is None:
            raise RuntimeError("administrative_context_required")
        return self.discover_registered(permission=permission)

    def discover_registered(self, *, permission, limit=100):
        """Read existing account/service-bound references without SQL calls or writes."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("resource_registry_limit_out_of_range")
        rows = self._read("discover", RESOURCE_TYPE, permission=permission,
                          service_id=self._service_id, limit=limit)
        visible = []
        for resource in rows:
            if (resource.account_id != self._account_id
                    or resource.service_id != self._service_id
                    or resource.type != RESOURCE_TYPE):
                continue
            if resource.status != "active":
                continue
            metadata = resource.metadata
            visible.append({
                "id": resource.id,
                "account_id": resource.account_id,
                "service_id": resource.service_id,
                "name": metadata.get("database_name"),
                "server_id": metadata.get("server_id"),
                "status": resource.status,
                "revision": resource.revision,
                "bytes_used": metadata.get("bytes_used"),
                "usage_measurable": metadata.get("usage_measurable", False),
            })
        return sorted(visible, key=lambda item: (
            item.get("server_id") or "", item.get("name") or ""))

    def invalidate(self, resource, *, administrative_authorized=False):
        if self._admin_context is not None and administrative_authorized is not True:
            raise PermissionError("superadmin_resource_registry_write_not_supported")
        if (getattr(resource, "account_id", None) != self._account_id
                or getattr(resource, "service_id", None) != self._service_id
                or getattr(resource, "type", None) != RESOURCE_TYPE):
            raise PermissionError("database_resource_not_authorized")
        if self._admin_context is None:
            self._write_context()
        self._view.invalidate(resource.id, expected_revision=resource.revision)
