"""Account-scoped durable outbox for manifest-declared plugin events."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time

from .contracts import AuthorizationRequest, ClientContext

_EVENT = re.compile(r"[a-z][a-z0-9_.-]{0,119}\Z")
_IDEMPOTENCY = re.compile(r"[A-Za-z0-9_.:-]{8,128}\Z")
_SENSITIVE_KEY = re.compile(r"password|secret|token|credential|private.?key|api.?key", re.I)


def _contains_sensitive_key(value, *, depth=0):
    if depth > 12:
        raise ValueError("event_payload_invalid")
    if isinstance(value, dict):
        return any(_SENSITIVE_KEY.search(str(key)) or
                   _contains_sensitive_key(item, depth=depth + 1)
                   for key, item in value.items())
    if isinstance(value, list):
        return any(_contains_sensitive_key(item, depth=depth + 1) for item in value)
    return False


class PluginEventError(RuntimeError):
    pass


class SQLitePluginEventOutbox:
    """Host-owned idempotent outbox; plugins receive an allowlisted view only."""

    def __init__(self, path, *, identity=None, authorization=None, client_context=None,
                 account_is_active=None, audit=None):
        self.path = Path(path).expanduser().absolute()
        if self.path.is_symlink():
            raise PluginEventError("event_store_path_invalid")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_is_active = account_is_active
        self._audit = audit
        self.initialize()

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        try:
            yield db
        finally:
            db.close()

    def initialize(self):
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS plugin_event_outbox(
                    event_id TEXT PRIMARY KEY, plugin_id TEXT NOT NULL,
                    account_id TEXT NOT NULL, event_type TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL, payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL, created_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt REAL NOT NULL, last_error TEXT,
                    UNIQUE(plugin_id,account_id,idempotency_key));
                CREATE INDEX IF NOT EXISTS plugin_event_due
                    ON plugin_event_outbox(status,next_attempt,created_at);
            """)
        if os.name != "nt":
            self.path.chmod(0o600)

    def for_plugin(self, plugin_id, event_types, permissions):
        return PluginEventView(self, plugin_id, event_types, permissions,
                               self._identity, self._authorization, self._client_context,
                               self._account_is_active, self._audit)

    def pending(self, limit=100):
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("event_limit_invalid")
        with self._db() as db:
            return tuple(dict(row) for row in db.execute(
                "SELECT * FROM plugin_event_outbox WHERE status='pending' AND next_attempt<=? ORDER BY created_at LIMIT ?",
                (time.time(), limit)))

    def deliver(self, event_id, handler):
        """Deliver to a host-registered consumer; callbacks are not plugin-selected."""
        if not callable(handler):
            raise ValueError("event_handler_invalid")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM plugin_event_outbox WHERE event_id=? AND status='pending' AND next_attempt<=?", (event_id,time.time())).fetchone()
            if row is None:
                db.rollback()
                return False
            attempt = int(row["attempts"]) + 1
            db.execute("UPDATE plugin_event_outbox SET status='delivering',attempts=? WHERE event_id=?", (attempt,event_id))
            db.commit()
        safe_event = {"id": row["event_id"], "plugin_id": row["plugin_id"],
                      "account_id": row["account_id"], "type": row["event_type"],
                      "payload": json.loads(row["payload_json"]), "created_at": row["created_at"]}
        try:
            handler(safe_event)
        except Exception:
            delay = min(3600, 15 * (2 ** min(attempt - 1, 8)))
            with self._db() as db:
                status = "failed" if attempt >= 12 else "pending"
                db.execute("UPDATE plugin_event_outbox SET status=?,next_attempt=?,last_error='consumer_failed' WHERE event_id=? AND status='delivering'", (status,time.time()+delay,event_id))
            return False
        with self._db() as db:
            db.execute("UPDATE plugin_event_outbox SET status='delivered',last_error=NULL WHERE event_id=? AND status='delivering'", (event_id,))
        return True

    def recover_interrupted(self):
        with self._db() as db:
            db.execute("UPDATE plugin_event_outbox SET status='pending',last_error='worker_interrupted' WHERE status='delivering'")


class PluginEventView:
    def __init__(self, store, plugin_id, event_types, permissions, identity,
                 authorization, client_context, account_is_active, audit=None):
        self._store = store
        self._plugin_id = plugin_id
        self._event_types = frozenset(event_types)
        self._permissions = frozenset(permissions)
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_is_active = account_is_active
        self._audit = audit

    def publish(self, event_type, *, idempotency_key, permission, payload):
        if event_type not in self._event_types or not _EVENT.fullmatch(event_type):
            raise PermissionError("event_not_declared")
        if permission not in self._permissions:
            raise PermissionError("event_permission_not_declared")
        identity = self._identity.current_identity()
        context = self._client_context()
        if (identity is None or identity.authenticated is not True or identity.role != "client"
                or not isinstance(context, ClientContext)
                or self._account_is_active(context.access_account_id) is not True):
            raise PermissionError("event_account_context_required")
        decision = self._authorization.authorize(AuthorizationRequest(
            identity=identity, permission=permission, client=context,
            resource_id=context.access_account_id, resource_type="account"))
        if getattr(decision, "allowed", False) is not True:
            raise PermissionError("event_publish_forbidden")
        if not isinstance(idempotency_key, str) or not _IDEMPOTENCY.fullmatch(idempotency_key):
            raise ValueError("event_idempotency_key_invalid")
        if not isinstance(payload, dict) or len(payload) > 64:
            raise ValueError("event_payload_invalid")
        if _contains_sensitive_key(payload):
            raise ValueError("event_sensitive_field_rejected")
        try:
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                 separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("event_payload_invalid") from exc
        if len(encoded.encode("utf-8")) > 16384:
            raise ValueError("event_payload_too_large")
        event_id = hashlib.sha256(f"{self._plugin_id}:{context.access_account_id}:{idempotency_key}".encode()).hexdigest()
        digest = hashlib.sha256(json.dumps({"type": event_type, "payload": payload},
                                           ensure_ascii=False, sort_keys=True,
                                           separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        with self._store._db() as db:
            db.execute("INSERT OR IGNORE INTO plugin_event_outbox(event_id,plugin_id,account_id,event_type,idempotency_key,payload_json,payload_hash,created_at,next_attempt) VALUES(?,?,?,?,?,?,?,?,?)",
                       (event_id,self._plugin_id,context.access_account_id,event_type,
                        idempotency_key,encoded,digest,time.time(),time.time()))
            row = db.execute("SELECT event_id,payload_hash FROM plugin_event_outbox WHERE plugin_id=? AND account_id=? AND idempotency_key=?", (self._plugin_id,context.access_account_id,idempotency_key)).fetchone()
        if row is None or row["payload_hash"] != digest:
            raise ValueError("event_idempotency_conflict")
        if self._audit is not None:
            try:
                self._audit.emit("plugin_event_published", {"plugin":self._plugin_id,"event":event_type,"account":context.access_account_id})
            except Exception:
                pass
        return row["event_id"]
