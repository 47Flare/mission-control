"""Account-scoped durable outbox for manifest-declared plugin events."""
from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Mapping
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
NOTIFICATION_EVENT_RATE_LIMIT = 120
NOTIFICATION_EVENT_RATE_WINDOW = 300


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
                 account_is_active=None, service_is_active=None, audit=None,
                 worker_mode=False, resolve_service_id=None):
        self.path = Path(path).expanduser().absolute()
        if self.path.is_symlink():
            raise PluginEventError("event_store_path_invalid")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_is_active = account_is_active
        self._service_is_active = service_is_active
        self._resolve_service_id = resolve_service_id
        self.worker_mode = worker_mode is True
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
                    service_id TEXT NOT NULL DEFAULT '',
                    permission TEXT NOT NULL DEFAULT '', idempotency_key TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL, created_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt REAL NOT NULL, last_error TEXT,
                    UNIQUE(plugin_id,account_id,idempotency_key));
                CREATE INDEX IF NOT EXISTS plugin_event_due
                    ON plugin_event_outbox(status,next_attempt,created_at);
                CREATE TABLE IF NOT EXISTS plugin_notification_event_limits(
                    plugin_id TEXT NOT NULL, account_id TEXT NOT NULL,
                    window_started REAL NOT NULL, event_count INTEGER NOT NULL,
                    PRIMARY KEY(plugin_id,account_id));
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(plugin_event_outbox)")}
            if "permission" not in columns:
                db.execute("ALTER TABLE plugin_event_outbox ADD COLUMN permission TEXT NOT NULL DEFAULT ''")
            if "service_id" not in columns:
                db.execute("ALTER TABLE plugin_event_outbox ADD COLUMN service_id TEXT NOT NULL DEFAULT ''")
        if os.name != "nt":
            self.path.chmod(0o600)

    def enqueue(self, *, event_id, plugin_id, account_id, event_type, service_id="", permission,
                idempotency_key, payload_json, payload_hash, rate_limited=False):
        """Atomically insert an event and apply a per-plugin/account notification cap."""
        now = time.time()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT event_id,payload_hash FROM plugin_event_outbox "
                "WHERE plugin_id=? AND account_id=? AND idempotency_key=?",
                (plugin_id, account_id, idempotency_key)).fetchone()
            if existing is None and rate_limited:
                limit = db.execute(
                    "SELECT window_started,event_count FROM plugin_notification_event_limits "
                    "WHERE plugin_id=? AND account_id=?", (plugin_id, account_id)).fetchone()
                if limit is None or now - float(limit["window_started"]) >= NOTIFICATION_EVENT_RATE_WINDOW:
                    db.execute("INSERT INTO plugin_notification_event_limits "
                               "(plugin_id,account_id,window_started,event_count) VALUES(?,?,?,1) "
                               "ON CONFLICT(plugin_id,account_id) DO UPDATE SET "
                               "window_started=excluded.window_started,event_count=1",
                               (plugin_id, account_id, now))
                elif int(limit["event_count"]) >= NOTIFICATION_EVENT_RATE_LIMIT:
                    db.rollback()
                    raise PermissionError("event_notification_rate_limited")
                else:
                    db.execute("UPDATE plugin_notification_event_limits SET event_count=event_count+1 "
                               "WHERE plugin_id=? AND account_id=?", (plugin_id, account_id))
            if existing is None:
                db.execute("INSERT INTO plugin_event_outbox(event_id,plugin_id,account_id,event_type,service_id,permission,idempotency_key,payload_json,payload_hash,created_at,next_attempt) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (event_id, plugin_id, account_id, event_type, service_id, permission,
                            idempotency_key, payload_json, payload_hash, now, now))
                existing = {"event_id": event_id, "payload_hash": payload_hash}
            db.commit()
            return dict(existing)

    def for_plugin(self, plugin_id, event_types, permissions, notification_events=()):
        return PluginEventView(self, plugin_id, event_types, permissions,
                               self._identity, self._authorization, self._client_context,
                               self._account_is_active, self._audit,
                               self.worker_mode, self._service_is_active,
                               self._resolve_service_id,
                               notification_events)

    def pending(self, limit=100, *, event_types=None):
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("event_limit_invalid")
        event_types = tuple(event_types or ())
        if event_types and (len(event_types) > 100 or any(not isinstance(item, str) or not _EVENT.fullmatch(item) for item in event_types)):
            raise ValueError("event_filter_invalid")
        with self._db() as db:
            if event_types:
                placeholders = ",".join("?" for _ in event_types)
                return tuple(dict(row) for row in db.execute(
                    f"SELECT * FROM plugin_event_outbox WHERE status='pending' AND next_attempt<=? AND event_type IN ({placeholders}) ORDER BY created_at LIMIT ?",
                    (time.time(), *event_types, limit)))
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
                      "permission": row["permission"],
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

    def fail(self, event_id, code):
        if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", code):
            code = "notification_dispatch_failed"
        with self._db() as db:
            db.execute("UPDATE plugin_event_outbox SET status='failed',last_error=? WHERE event_id=? AND status='pending'",
                       (code, event_id))

    def suppress_delivering(self, event_id, code):
        """Finish a claimed event as suppressed without exposing plugin data."""
        if not isinstance(code, str) or not re.fullmatch(
                r"notification_suppressed_[a-z][a-z0-9_]{0,79}", code):
            code = "notification_suppressed_guard_result_invalid"
        with self._db() as db:
            return db.execute("UPDATE plugin_event_outbox SET status='failed',last_error=? "
                              "WHERE event_id=? AND status='delivering'",
                              (code, event_id)).rowcount == 1

    def pending_notifications(self, now, limit):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("notification_limit_invalid")
        with self._db() as db:
            return tuple(dict(row) for row in db.execute("""SELECT d.id,d.state,d.attempts,
                n.id AS notification_id,n.recipient_id,n.account_id,n.plugin_id,
                n.event_type,n.permission,n.service_key,n.resource_id,n.title,n.summary,
                n.email_title,n.email_summary,n.email_language,n.template_version
                FROM core_notification_deliveries d JOIN core_notifications n ON n.id=d.notification_id
                WHERE d.channel='email' AND d.state='queued' AND d.next_attempt<=?
                ORDER BY d.next_attempt,n.created_at LIMIT ?""", (now, limit)).fetchall())

    def notification_event_context(self, notification_id):
        """Return the bounded original event context needed for a delivery guard."""
        with self._db() as db:
            row = db.execute("""SELECT e.event_id,e.plugin_id,e.account_id,e.event_type,
                e.service_id,e.permission,e.payload_json FROM core_notifications n
                JOIN plugin_event_outbox e ON e.event_id=n.event_id WHERE n.id=?""",
                (notification_id,)).fetchone()
        if row is None:
            return None
        try:
            payload = json.loads(row["payload_json"])
        except (TypeError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None
        return {"event_id": row["event_id"], "plugin_id": row["plugin_id"],
                "account_id": row["account_id"], "event_type": row["event_type"],
                "service_id": row["service_id"], "permission": row["permission"],
                "payload": payload}

    def notification_status_for(self, *, plugin_id, account_id, event_id):
        """Return only aggregate, allowlisted notification state for one event."""
        with self._db() as db:
            event = db.execute("""SELECT event_type,status,last_error FROM plugin_event_outbox
                WHERE event_id=? AND plugin_id=? AND account_id=?""",
                (event_id, plugin_id, account_id)).fetchone()
            if event is None:
                return None
            rows = db.execute("""SELECT d.channel,d.state,d.last_error,COUNT(*) AS n
                FROM core_notification_deliveries d
                JOIN core_notifications n ON n.id=d.notification_id
                WHERE n.event_id=? AND n.plugin_id=? AND n.account_id=?
                GROUP BY d.channel,d.state,d.last_error""",
                (event_id, plugin_id, account_id)).fetchall()
            inbox_count = db.execute("""SELECT COUNT(*) FROM core_notifications
                WHERE event_id=? AND plugin_id=? AND account_id=? AND in_app_enabled=1""",
                (event_id, plugin_id, account_id)).fetchone()[0]
        event_states = {"pending", "delivering", "delivered", "failed"}
        event_state = event["status"] if event["status"] in event_states else "failed"
        reason = None
        if isinstance(event["last_error"], str) and event["last_error"].startswith(
                "notification_suppressed_"):
            candidate = event["last_error"][len("notification_suppressed_"):]
            if candidate in {"guard_unavailable", "guard_busy", "guard_timeout",
                             "event_invalid", "service_inactive",
                             "invalid_reference", "resource_unavailable", "guard_error",
                             "guard_result_invalid", "eligible", "resource_closed",
                             "resource_changed", "account_inactive", "expired"}:
                reason = candidate
        elif event["last_error"] in {"notification_dispatch_failed",
                                    "event_permission_mismatch", "plugin_inactive"}:
            reason = event["last_error"]
        channels = {}
        if inbox_count:
            channels["in_app"] = "accepted"
        names = {"accepted", "queued", "sending", "cancelled", "failed", "uncertain", "disabled"}
        email_states = set()
        for row in rows:
            if row["channel"] != "email":
                continue
            state = row["state"] if row["state"] in names else "failed"
            email_states.add(state)
        if email_states:
            channels["email"] = next(iter(email_states)) if len(email_states) == 1 else "partial"
        if event_state == "failed" and isinstance(event["last_error"], str) and event["last_error"].startswith(
                "notification_suppressed_"):
            overall = "suppressed"
        elif event_state in {"pending", "delivering"}:
            overall = "pending" if event_state == "pending" else "processing"
        elif event_state == "failed":
            overall = "failed"
        elif channels and all(value == "accepted" for value in channels.values()):
            overall = "accepted"
        elif "partial" in channels.values() or "accepted" in channels.values():
            overall = "partial"
        elif any(value in {"queued", "sending"} for value in channels.values()):
            overall = "processing" if "sending" in channels.values() else "pending"
        elif any(value in {"failed", "uncertain"} for value in channels.values()):
            overall = "failed" if "failed" in channels.values() else "uncertain"
        elif any(value in {"cancelled", "disabled"} for value in channels.values()):
            overall = "suppressed"
        else:
            overall = "accepted"
        return {"event_type": event["event_type"], "state": overall,
                "reason_code": reason, "channels": channels}

    def claim_notification_delivery(self, delivery_id):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE core_notification_deliveries SET state='sending',attempts=attempts+1 WHERE id=? AND state='queued' AND next_attempt<=?",
                                 (delivery_id, time.time())).rowcount
            db.commit()
            return changed == 1

    def set_notification_delivery(self, delivery_id, state, error=None, *,
                                  next_attempt=None, accepted_at=None):
        allowed = {"queued", "accepted", "failed", "uncertain", "cancelled", "disabled"}
        if state not in allowed:
            raise ValueError("notification_delivery_state_invalid")
        with self._db() as db:
            db.execute("""UPDATE core_notification_deliveries SET state=?,last_error=?,
                next_attempt=COALESCE(?,next_attempt),accepted_at=COALESCE(?,accepted_at) WHERE id=?""",
                       (state, error, next_attempt, accepted_at, delivery_id))

    def recover_notification_deliveries(self):
        """A crash during SMTP is ambiguous; never resend an uncertain DATA."""
        with self._db() as db:
            return db.execute("UPDATE core_notification_deliveries SET state='uncertain',last_error='worker_interrupted_result_uncertain' WHERE state='sending'").rowcount


class PluginEventView:
    def __init__(self, store, plugin_id, event_types, permissions, identity,
                 authorization, client_context, account_is_active, audit=None,
                 worker_mode=False, service_is_active=None, resolve_service_id=None,
                 notification_events=()):
        self._store = store
        self._plugin_id = plugin_id
        self._event_types = frozenset(event_types)
        self._permissions = frozenset(permissions)
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_is_active = account_is_active
        self._audit = audit
        self._worker_mode = worker_mode is True
        self._service_is_active = service_is_active
        self._resolve_service_id = resolve_service_id
        self._notification_policies = {
            item.get("event"): item for item in notification_events
            if isinstance(item, Mapping) and isinstance(item.get("event"), str)}

    def publish(self, event_type, *, idempotency_key, permission, payload):
        if event_type not in self._event_types or not _EVENT.fullmatch(event_type):
            raise PermissionError("event_not_declared")
        if permission not in self._permissions:
            raise PermissionError("event_permission_not_declared")
        notification_policy = self._notification_policies.get(event_type)
        if notification_policy is not None and permission != notification_policy.get("permission"):
            raise PermissionError("event_notification_permission_mismatch")
        if notification_policy is not None:
            from .notifications import notification_payload_valid
            if not notification_payload_valid(notification_policy, payload):
                raise ValueError("event_notification_payload_invalid")
        try:
            identity = self._identity.current_identity()
        except RuntimeError:
            identity = None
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
        service_id = ""
        if notification_policy is not None and callable(self._resolve_service_id):
            service_id = self._resolve_service_id(
                context.access_account_id, notification_policy["service_key"], self._plugin_id) or ""
        digest = hashlib.sha256(json.dumps({"type": event_type, "payload": payload},
                                           ensure_ascii=False, sort_keys=True,
                                           separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        try:
            row = self._store.enqueue(
                event_id=event_id, plugin_id=self._plugin_id,
                account_id=context.access_account_id, event_type=event_type,
                service_id=service_id, permission=permission,
                idempotency_key=idempotency_key, payload_json=encoded,
                payload_hash=digest, rate_limited=notification_policy is not None)
        except PermissionError as exc:
            if str(exc) == "event_notification_rate_limited" and self._audit is not None:
                try:
                    self._audit.emit("plugin_notification_rate_limited", {
                        "plugin": self._plugin_id, "event": event_type,
                        "account": context.access_account_id})
                except Exception:
                    pass
            raise
        if row is None or row["payload_hash"] != digest:
            raise ValueError("event_idempotency_conflict")
        if self._audit is not None:
            try:
                self._audit.emit("plugin_event_published", {"plugin":self._plugin_id,"event":event_type,"account":context.access_account_id})
            except Exception:
                pass
        return row["event_id"]

    def notification_status(self, event_id):
        """Poll a sanitized event status within the caller's authorized account."""
        if not isinstance(event_id, str) or not re.fullmatch(r"[a-f0-9]{64}", event_id):
            raise ValueError("notification_status_reference_invalid")
        event_row = None
        try:
            identity = self._identity.current_identity()
        except RuntimeError:
            identity = None
        context = self._client_context()
        if (identity is None or identity.authenticated is not True or identity.role != "client"
                or not isinstance(context, ClientContext)
                or self._account_is_active(context.access_account_id) is not True):
            raise PermissionError("event_account_context_required")
        with self._store._db() as db:
            event_row = db.execute("""SELECT event_type,service_id,permission
                FROM plugin_event_outbox WHERE event_id=? AND plugin_id=? AND account_id=?""",
                (event_id, self._plugin_id, context.access_account_id)).fetchone()
        if event_row is None:
            return None
        policy = self._notification_policies.get(event_row["event_type"])
        if (policy is None or event_row["permission"] != policy.get("permission")
                or not event_row["service_id"]
                or not callable(self._service_is_active)
                or self._service_is_active(context.access_account_id, event_row["service_id"],
                                           self._plugin_id) is not True):
            raise PermissionError("notification_status_forbidden")
        decision = self._authorization.authorize(AuthorizationRequest(
            identity=identity, permission=policy["permission"], client=context,
            resource_id=context.access_account_id, resource_type="account"))
        if getattr(decision, "allowed", False) is not True:
            raise PermissionError("notification_status_forbidden")
        status = self._store.notification_status_for(
            plugin_id=self._plugin_id, account_id=context.access_account_id,
            event_id=event_id)
        if status is not None and self._audit is not None:
            try:
                self._audit.emit("plugin_notification_status_read", {
                    "plugin": self._plugin_id, "event": event_row["event_type"],
                    "account": context.access_account_id})
            except Exception:
                pass
        return status

    def publish_from_worker(self, event_type, *, account_id, service_id,
                            idempotency_key, permission, payload):
        """Publish for a verified active service from the supervised plugin worker only."""
        if not self._worker_mode:
            raise PermissionError("worker_event_publisher_unavailable")
        if event_type not in self._event_types or permission not in self._permissions:
            raise PermissionError("event_not_declared")
        notification_policy = self._notification_policies.get(event_type)
        if notification_policy is not None and permission != notification_policy.get("permission"):
            raise PermissionError("event_notification_permission_mismatch")
        if notification_policy is not None:
            from .notifications import notification_payload_valid
            if not notification_payload_valid(notification_policy, payload):
                raise ValueError("event_notification_payload_invalid")
        # Background tasks have no browser account context. Resolve the
        # service association from the host-approved event policy instead of
        # requiring plugins to keep or manufacture an internal service ID.
        # A supplied concrete ID remains supported for existing SDK clients.
        if (notification_policy is not None
                and isinstance(account_id, str)
                and isinstance(notification_policy.get("service_key"), str)
                and callable(self._resolve_service_id)):
            declared_service_id = self._resolve_service_id(
                account_id, notification_policy["service_key"], self._plugin_id)
            if service_id is None:
                service_id = declared_service_id
            elif service_id != declared_service_id:
                raise PermissionError("event_service_context_required")
        if (not isinstance(account_id, str) or not account_id
                or not isinstance(service_id, str) or not service_id
                or self._account_is_active(account_id) is not True
                or not callable(self._service_is_active)
                or self._service_is_active(account_id, service_id, self._plugin_id) is not True):
            raise PermissionError("event_service_context_required")
        if not isinstance(idempotency_key, str) or not _IDEMPOTENCY.fullmatch(idempotency_key):
            raise ValueError("event_idempotency_key_invalid")
        if not isinstance(payload, dict) or len(payload) > 64 or _contains_sensitive_key(payload):
            raise ValueError("event_payload_invalid")
        try:
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                 separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("event_payload_invalid") from exc
        if len(encoded.encode("utf-8")) > 16384:
            raise ValueError("event_payload_too_large")
        event_id = hashlib.sha256(
            f"{self._plugin_id}:{account_id}:{idempotency_key}".encode()).hexdigest()
        digest = hashlib.sha256(json.dumps(
            {"type": event_type, "payload": payload}, ensure_ascii=False,
            sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        try:
            row = self._store.enqueue(
                event_id=event_id, plugin_id=self._plugin_id,
                account_id=account_id, event_type=event_type,
                service_id=service_id, permission=permission,
                idempotency_key=idempotency_key, payload_json=encoded,
                payload_hash=digest, rate_limited=notification_policy is not None)
        except PermissionError as exc:
            if str(exc) == "event_notification_rate_limited" and self._audit is not None:
                try:
                    self._audit.emit("plugin_notification_rate_limited", {
                        "plugin": self._plugin_id, "event": event_type,
                        "account": account_id})
                except Exception:
                    pass
            raise
        if row is None or row["payload_hash"] != digest:
            raise ValueError("event_idempotency_conflict")
        if self._audit is not None:
            try:
                self._audit.emit("plugin_event_published", {
                    "plugin": self._plugin_id, "event": event_type,
                    "account": account_id, "source": "supervised_worker"})
            except Exception:
                pass
        return row["event_id"]

    def emit(self, event_type, payload, idempotency_key):
        """EventSink adapter for manifest-declared notification events."""
        policy = self._notification_policies.get(event_type)
        if policy is None:
            raise PermissionError("event_notification_not_declared")
        if not isinstance(payload, dict):
            raise ValueError("event_payload_invalid")
        try:
            identity = self._identity.current_identity()
        except RuntimeError:
            identity = None
        if identity is not None and identity.authenticated and identity.role == "client":
            return self.publish(event_type, idempotency_key=idempotency_key,
                                permission=policy["permission"], payload=payload)
        if self._worker_mode:
            return self.publish_from_worker(
                event_type, account_id=payload.get("account_id"),
                service_id=payload.get("service_id"),
                idempotency_key=idempotency_key,
                permission=policy["permission"], payload=payload)
        raise PermissionError("event_account_context_required")
