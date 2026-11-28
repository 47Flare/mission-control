"""Resource-scoped read service. The agent port is host supplied and allowlisted."""

from __future__ import annotations

from collections.abc import Mapping
import json

from .security import MAX_BYTES, MAX_LINES, bounded_int, filter_records, normalize_record, valid_source_definition


class LogViewerUnavailable(RuntimeError):
    pass


class LogViewerService:
    def __init__(self, *, resource_registry, entitlement_port, reader, audit_port,
                 source_registry=None):
        self._resources = resource_registry
        self._entitlements = entitlement_port
        self._reader = reader
        self._audit = audit_port
        self._source_registry = source_registry

    def list_sites(self, *, identity, account_context=None):
        self._require_ready(reader=False, sources=False)
        if getattr(identity, "authenticated", False) is not True:
            raise PermissionError("authentication_required")
        if getattr(identity, "role", None) == "superadmin":
            if account_context is None:
                raise PermissionError("account_context_required")
        items = self._resources.discover("hosting", permission="log-viewer:view", context=account_context)
        self._require_entitlement("log-viewer:view", account_context)
        return tuple(items)

    def list_sources(self, *, identity, resource_id, account_context=None):
        self._require_ready(reader=False, sources=True)
        if getattr(identity, "authenticated", False) is not True:
            raise PermissionError("authentication_required")
        self._require_entitlement("log-viewer:view", account_context)
        if getattr(identity, "role", None) == "superadmin":
            if account_context is None:
                raise PermissionError("account_context_required")
        resource = self._resources.get(resource_id, permission="log-viewer:view", context=account_context)
        if resource is None:
            self._record_if_available("log.sources", "denied", context=account_context,
                                      resource_type="hosting", operation="view")
            raise PermissionError("resource_denied")
        sources = self._source_registry.sources_for_resource(resource)
        safe_sources = tuple({"id": item["id"], "kind": item["kind"],
                              "server": item["server"], "label": str(item.get("label") or item["kind"])[:48]}
                             for item in sources if valid_source_definition(item)
                             and item.get("resource_id") == resource_id)
        return safe_sources

    def read_site(self, *, identity, resource_id, source_id, limit=100, cursor=None,
                  account_context=None, filters=None):
        self._require_ready()
        if getattr(identity, "authenticated", False) is not True:
            raise PermissionError("authentication_required")
        limits = self._require_entitlement("log-viewer:view", account_context)
        limit = min(bounded_int(limit, 100, 1, MAX_LINES), limits.get("max_lines", MAX_LINES))
        max_history_days = limits.get("history_days", 0)
        if max_history_days <= 0:
            self._record_if_available("log.read", "denied", context=account_context,
                                      resource_type="hosting", operation="view")
            raise PermissionError("history_limit_unavailable")
        if not isinstance(resource_id, str) or len(resource_id) > 192:
            raise PermissionError("resource_denied")
        if not isinstance(source_id, str) or len(source_id) > 96:
            raise PermissionError("source_denied")
        if cursor is not None and (not isinstance(cursor, str) or len(cursor) > 512):
            raise PermissionError("cursor_invalid")
        if getattr(identity, "role", None) == "superadmin":
            if account_context is None:
                self._record_if_available("log.read", "denied", resource_type="hosting",
                                          operation="view")
                raise PermissionError("account_context_required")
        resource = self._resources.get(resource_id, permission="log-viewer:view", context=account_context)
        if resource is None:
            self._record_if_available("log.read", "denied", context=account_context,
                                      resource_type="hosting", operation="view")
            raise PermissionError("resource_denied")
        # Sources are returned by an administrator-controlled server registry, never HTTP input.
        definitions = self._source_registry.sources_for_resource(resource)
        source = next((item for item in definitions if item.get("id") == source_id), None)
        if source is None or not valid_source_definition(source) or source.get("resource_id") != resource_id:
            self._record_if_available("log.read", "denied", context=account_context,
                                      resource_type="hosting", operation="view")
            raise PermissionError("source_denied")
        # Entitlements are re-read immediately before reading; the approved host
        # adapter must enforce this ceiling at the source as well.
        self._require_entitlement("log-viewer:view", account_context)
        try:
            page = self._reader.read_page(
                resource_id=resource_id, source_id=source_id, cursor=cursor,
                max_lines=limit, max_bytes=MAX_BYTES,
                max_history_days=max_history_days,
                account_context=account_context,
            )
            raw_entries = page.get("entries", ())
            if not isinstance(raw_entries, (list, tuple)) or len(raw_entries) > limit:
                raise LogViewerUnavailable("log_source_unavailable")
            entries = [entry for item in page.get("entries", ())
                       if (entry := normalize_record(item, source)) is not None]
            entries = filter_records(entries, **(filters or {}))
            if sum(len(json.dumps(item, ensure_ascii=False).encode("utf-8"))
                   for item in entries) > MAX_BYTES:
                raise LogViewerUnavailable("log_source_unavailable")
            response_bytes = sum(len(json.dumps(item, ensure_ascii=False).encode("utf-8"))
                                 for item in entries)
            result = {"entries": entries, "next_cursor": page.get("next_cursor"),
                      "has_more": bool(page.get("has_more")), "source": source["id"]}
        except Exception:
            self._record("log.read", "unavailable", severity="warning",
                         resource_type="hosting", operation="view", context=account_context)
            raise LogViewerUnavailable("log_source_unavailable") from None
        # Keep audit-sink failures outside the reader error handler: the logs
        # remain withheld, and an audit outage is not misreported as an agent
        # outage.
        self._record("log.read", "success", resource_type="hosting", operation="view",
                     count=len(entries), bytes=response_bytes, context=account_context)
        return result

    def export_site(self, *, identity, resource_id, source_id, account_context=None):
        self._require_ready()
        limits = self._require_entitlement("log-viewer:download", account_context)
        limit = min(MAX_LINES, limits.get("max_export_lines", 0))
        if limit < 1:
            self._record_if_available("log.read", "denied", context=account_context,
                                      resource_type="hosting", operation="download")
            raise PermissionError("download_limit_unavailable")
        result = self.read_site(identity=identity, resource_id=resource_id, source_id=source_id,
                                limit=limit, account_context=account_context)
        self._record("log.read", "success", resource_type="hosting", operation="download",
                     count=len(result["entries"]), bytes=sum(
                         len(json.dumps(item, ensure_ascii=False).encode("utf-8"))
                         for item in result["entries"]), context=account_context)
        return result

    def _record(self, event, result, *, severity="info", count=None, bytes=None, resource_type=None,
                operation=None, context=None):
        if self._audit is None:
            raise LogViewerUnavailable("audit_unavailable")
        metadata = {"feature": "site_logs"}
        if count is not None:
            metadata["count"] = count
        if bytes is not None:
            metadata["bytes"] = bytes
        if resource_type:
            metadata["resource_type"] = resource_type
        if operation:
            metadata["operation"] = operation
        try:
            audit_result = result if result in {"success", "denied", "unavailable"} else "unavailable"
            fields = {"category": "operations", "result": audit_result,
                      "severity": severity, "metadata": metadata}
            self._audit.emit(event, fields, context=context)
        except Exception:
            raise LogViewerUnavailable("audit_unavailable") from None

    def _record_if_available(self, event, result, *, context=None, resource_type=None,
                             operation=None):
        if self._audit is not None:
            self._record(event, result, severity="warning", context=context,
                         resource_type=resource_type, operation=operation)

    def _require_ready(self, *, reader=True, sources=True):
        required = [self._resources, self._entitlements, self._audit]
        if reader:
            required.append(self._reader)
        if sources:
            required.append(self._source_registry)
        if any(item is None for item in required):
            raise LogViewerUnavailable("integration_not_configured")

    def _require_entitlement(self, permission, account_context):
        if self._entitlements is None:
            raise LogViewerUnavailable("integration_not_configured")
        limits = self._entitlements.limits_for_service(
            "log-viewer.logs", permission=permission, context=account_context)
        return {key: value.get("value") for key, value in limits.items()
                if isinstance(value, Mapping) and type(value.get("value")) is int}
