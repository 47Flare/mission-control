"""Write sanitized SQL read events to the existing Core database_audit table."""
from datetime import datetime, timezone
import json


_OPERATIONS = {"list_tables", "describe_table", "read_page"}
_RESULTS = {"success", "denied", "revoked", "failed"}
_EVENT_FIELDS = {"actor_id", "account_id", "hosting_id", "database_id", "operation", "result"}


class CoreDatabaseReadAudit:
    """Callable audit sink; Core connection/API is injected and never imported."""

    def __init__(self, clients_api, *, clock=None):
        if clients_api is None or not callable(getattr(clients_api, "connect", None)):
            raise ValueError("Core clients connection API is required")
        self._clients = clients_api
        self._clock = clock or (lambda: datetime.now(timezone.utc).isoformat())

    def __call__(self, event):
        if not isinstance(event, dict) or set(event) != _EVENT_FIELDS:
            raise ValueError("invalid audit event")
        if event["operation"] not in _OPERATIONS or event["result"] not in _RESULTS:
            raise ValueError("invalid audit event")
        for field in ("actor_id", "account_id", "hosting_id", "database_id"):
            value = event[field]
            if not isinstance(value, str) or not value or len(value) > 128:
                raise ValueError("invalid audit event")

        action = f"sql_read_{event['operation']}_{event['result']}"
        detail = json.dumps({
            "account_id": event["account_id"],
            "result": event["result"],
        }, sort_keys=True, separators=(",", ":"))
        with self._clients.connect() as db:
            db.execute(
                "INSERT INTO database_audit(at,actor,action,database_id,hosting_id,detail) "
                "VALUES(?,?,?,?,?,?)",
                (self._clock(), event["actor_id"], action,
                 event["database_id"], event["hosting_id"], detail),
            )
