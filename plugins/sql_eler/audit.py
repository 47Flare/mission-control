"""Sanitized bridge from plugin audit events to a Core-owned audit sink."""
from datetime import datetime, timezone
from collections.abc import Mapping


_ALLOWED_OPERATIONS = {"list_tables", "describe_table", "read_page"}
_ALLOWED_RESULTS = {"success", "denied", "revoked", "failed"}


class CoreAuditAdapter:
    def __init__(self, sink):
        if not callable(sink) and not callable(getattr(sink, "emit", None)):
            raise ValueError("Core audit sink is required")
        self._sink = sink

    def __call__(self, event):
        if not isinstance(event, Mapping):
            raise ValueError("invalid SQL audit event")
        operation, result = event.get("operation"), event.get("result")
        if operation not in _ALLOWED_OPERATIONS or result not in _ALLOWED_RESULTS:
            raise ValueError("invalid SQL audit event")
        safe = {
            "module": "database_manager",
            "actor_id": event.get("actor_id"),
            "account_id": event.get("account_id"),
            "hosting_id": event.get("hosting_id"),
            "database_id": event.get("database_id"),
            "operation": operation,
            "result": result,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        if any(not isinstance(safe[key], str) or not safe[key]
               for key in ("actor_id", "account_id", "hosting_id", "database_id")):
            raise ValueError("incomplete SQL audit context")
        if callable(self._sink):
            self._sink(safe)
        else:
            self._sink.emit("database_read", safe)
