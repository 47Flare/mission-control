"""Transactional Core event outbox with explicit, host-authorized delivery.

No worker starts at import or application initialization. Dispatch is an
explicit host operation and provides at-least-once delivery; consumers must
deduplicate by event ID because a process can fail after its side effect and
before recording the acknowledgement.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3
from typing import Callable, Mapping
from uuid import uuid4


_EVENT_TYPE = re.compile(r"(?:core|[a-z][a-z0-9-]{0,62})(?:\.[a-z][a-z0-9_-]{0,62}){1,5}\Z")
_PLUGIN_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_SENSITIVE_KEY = re.compile(
    r"(?:password|passwd|token|secret|credential|cookie|session|authorization|body|content)",
    re.IGNORECASE)
_MAX_PAYLOAD_BYTES = 8192
_MAX_ATTEMPTS = 8


class CoreEventError(ValueError):
    """Event data or delivery request violates the Core contract."""


class ScopedCoreEventPublisher:
    """Narrow plugin capability; producer, type allowlist and account are fixed."""

    def __init__(self, store, plugin_id, event_types, account_id=None):
        if not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None:
            raise CoreEventError("invalid plugin ID")
        allowed = frozenset(event_types)
        if not allowed:
            raise CoreEventError("event publisher requires approved types")
        if any(not isinstance(event_type, str)
               or _EVENT_TYPE.fullmatch(event_type) is None
               or not event_type.startswith(plugin_id + ".")
               for event_type in allowed):
            raise CoreEventError("plugin event type must use its namespace")
        if account_id is not None:
            _text(account_id, "account ID", 64)
        self._store = store
        self._plugin_id = plugin_id
        self._event_types = allowed
        self._account_id = account_id

    def publish(self, event_type, *, subject_ref, idempotency_key, payload=None,
                correlation_id=None, schema_version=1):
        if not isinstance(event_type, str) or event_type not in self._event_types:
            raise CoreEventError("event type not approved for plugin")
        return self._store.publish(event_type, subject_ref=subject_ref,
            idempotency_key=idempotency_key, payload=payload,
            producer=self._plugin_id, account_id=self._account_id,
            correlation_id=correlation_id, schema_version=schema_version)


@dataclass(frozen=True)
class CoreEvent:
    event_id: str
    event_type: str
    schema_version: int
    occurred_at: str
    producer: str
    account_id: str | None
    subject_ref: str
    correlation_id: str | None
    idempotency_key: str
    payload: Mapping


def _text(value, label, maximum=200):
    if (not isinstance(value, str) or not value or len(value) > maximum
            or any(ord(char) < 32 for char in value)):
        raise CoreEventError(f"invalid {label}")
    return value


def _payload(value):
    if not isinstance(value, Mapping) or len(value) > 64:
        raise CoreEventError("invalid event payload")

    def validate(item, depth=0):
        if depth > 8:
            raise CoreEventError("event payload too deeply nested")
        if isinstance(item, Mapping):
            for key, child in item.items():
                if not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key):
                    raise CoreEventError("invalid event payload key")
                if _SENSITIVE_KEY.search(key):
                    raise CoreEventError("sensitive event payload key")
                validate(child, depth + 1)
        elif isinstance(item, (list, tuple)):
            if len(item) > 256:
                raise CoreEventError("event payload list too large")
            for child in item:
                validate(child, depth + 1)
        elif item is not None and type(item) not in (str, int, float, bool):
            raise CoreEventError("event payload must be JSON data")

    validate(value)
    try:
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise CoreEventError("event payload must be JSON data") from exc
    if len(encoded.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise CoreEventError("event payload too large")
    return encoded


def initialize_event_tables(db):
    """Create additive event tables inside the caller's schema transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS core_event_outbox (
        event_id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        schema_version INTEGER NOT NULL CHECK(schema_version > 0),
        occurred_at TEXT NOT NULL,
        producer TEXT NOT NULL,
        account_id TEXT REFERENCES core_accounts(id),
        subject_ref TEXT NOT NULL,
        correlation_id TEXT,
        idempotency_key TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(producer,idempotency_key))""")
    db.execute("""CREATE TABLE IF NOT EXISTS core_event_subscriptions (
        plugin_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
        updated_at TEXT NOT NULL,
        PRIMARY KEY(plugin_id,event_type))""")
    db.execute("""CREATE TABLE IF NOT EXISTS core_event_subscription_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        occurred_at TEXT NOT NULL,
        actor_ref TEXT NOT NULL,
        plugin_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('enabled','disabled')))""")
    db.execute("""CREATE TABLE IF NOT EXISTS core_event_deliveries (
        plugin_id TEXT NOT NULL,
        event_id TEXT NOT NULL REFERENCES core_event_outbox(event_id) ON DELETE CASCADE,
        state TEXT NOT NULL CHECK(state IN ('pending','processing','delivered','failed','blocked')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
        available_at TEXT NOT NULL,
        lease_owner TEXT,
        lease_until TEXT,
        last_error TEXT,
        created_at TEXT NOT NULL,
        delivered_at TEXT,
        PRIMARY KEY(plugin_id,event_id))""")
    db.execute("CREATE INDEX IF NOT EXISTS core_event_outbox_order_idx "
               "ON core_event_outbox(occurred_at,event_id)")
    db.execute("CREATE INDEX IF NOT EXISTS core_event_delivery_claim_idx "
               "ON core_event_deliveries(plugin_id,state,available_at,lease_until)")
    db.execute("""CREATE TRIGGER IF NOT EXISTS core_admin_audit_to_event_outbox
        AFTER INSERT ON core_admin_audit
        BEGIN
          INSERT INTO core_event_outbox
            (event_id,event_type,schema_version,occurred_at,producer,account_id,
             subject_ref,correlation_id,idempotency_key,payload_json,created_at)
          VALUES(
            'evt_' || lower(hex(randomblob(16))),
            'core.' || NEW.event,
            1, NEW.occurred_at, 'core',
            CASE
              WHEN NEW.entity_type='account' THEN NEW.entity_id
              WHEN NEW.entity_type='server' THEN
                (SELECT account_id FROM core_servers WHERE id=NEW.entity_id)
              WHEN NEW.entity_type IN ('membership','permission') THEN
                CASE WHEN instr(NEW.entity_id,':')=0 THEN NULL ELSE
                  CASE WHEN instr(substr(NEW.entity_id,instr(NEW.entity_id,':')+1),':')=0
                    THEN substr(NEW.entity_id,instr(NEW.entity_id,':')+1)
                    ELSE substr(substr(NEW.entity_id,instr(NEW.entity_id,':')+1),
                      1,instr(substr(NEW.entity_id,instr(NEW.entity_id,':')+1),':')-1)
                  END
                END
              WHEN NEW.entity_type='permission_override' THEN
                substr(NEW.entity_id,1,instr(NEW.entity_id,':')-1)
              WHEN NEW.entity_type='service' THEN
                (SELECT account_id FROM core_account_services WHERE id=NEW.entity_id)
              WHEN NEW.entity_type='account_package' THEN
                (SELECT account_id FROM core_account_packages WHERE id=NEW.entity_id)
              ELSE NULL
            END,
            NEW.entity_id, NULL, 'admin-audit:' || NEW.id, '{}', NEW.occurred_at
          );
        END""")


def emit_on_connection(db, *, event_type, producer="core", account_id=None,
                       subject_ref, payload=None, idempotency_key,
                       correlation_id=None, schema_version=1, occurred_at=None):
    """Append to an existing domain transaction; never commits its connection."""
    if not isinstance(event_type, str) or _EVENT_TYPE.fullmatch(event_type) is None:
        raise CoreEventError("invalid event type")
    _text(producer, "producer", 64)
    _text(subject_ref, "subject reference")
    _text(idempotency_key, "idempotency key")
    if account_id is not None:
        _text(account_id, "account ID", 64)
    if correlation_id is not None:
        _text(correlation_id, "correlation ID", 128)
    if type(schema_version) is not int or schema_version < 1:
        raise CoreEventError("invalid event schema version")
    payload_json = _payload({} if payload is None else payload)
    when = occurred_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    event_id = "evt_" + uuid4().hex
    existing = db.execute("""SELECT event_id,event_type,schema_version,account_id,
        subject_ref,correlation_id,payload_json FROM core_event_outbox
        WHERE producer=? AND idempotency_key=?""", (producer, idempotency_key)).fetchone()
    if existing is not None:
        comparable = (existing["event_type"], existing["schema_version"],
                      existing["account_id"], existing["subject_ref"],
                      existing["correlation_id"], existing["payload_json"])
        requested = (event_type, schema_version, account_id, subject_ref,
                     correlation_id, payload_json)
        if comparable != requested:
            raise CoreEventError("event idempotency conflict")
        return existing["event_id"]
    db.execute("""INSERT INTO core_event_outbox
        (event_id,event_type,schema_version,occurred_at,producer,account_id,
         subject_ref,correlation_id,idempotency_key,payload_json,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (event_id, event_type, schema_version, when, producer, account_id,
         subject_ref, correlation_id, idempotency_key, payload_json, when))
    return event_id


def _event_from_row(row):
    return CoreEvent(row["event_id"], row["event_type"], row["schema_version"],
                     row["occurred_at"], row["producer"], row["account_id"],
                     row["subject_ref"], row["correlation_id"],
                     row["idempotency_key"], json.loads(row["payload_json"]))


class CoreEventStore:
    """Host-owned outbox and delivery ledger; dispatch is never automatic."""

    def __init__(self, database_path):
        self.path = Path(database_path)

    def scoped_publisher(self, plugin_id, *, approved_event_types, account_id=None):
        """Create a capability for trusted host composition, never for a plugin."""
        return ScopedCoreEventPublisher(self, plugin_id, approved_event_types, account_id)

    def _connect(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise RuntimeError("core_event_database_unavailable")
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def subscribe(self, plugin_id, event_type, *, approved_event_types):
        """Persist a host-approved exact subscription; no wildcard subscriptions."""
        if not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None:
            raise CoreEventError("invalid plugin ID")
        if not isinstance(event_type, str) or _EVENT_TYPE.fullmatch(event_type) is None:
            raise CoreEventError("invalid event type")
        if event_type not in frozenset(approved_event_types):
            raise CoreEventError("event subscription not declared")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO core_event_subscriptions
                (plugin_id,event_type,enabled,updated_at) VALUES(?,?,1,?)
                ON CONFLICT(plugin_id,event_type) DO UPDATE SET
                  enabled=1,updated_at=excluded.updated_at""",
                (plugin_id, event_type, now))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def subscription_snapshot(self):
        """Read current subscription state without initializing or mutating schema."""
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute(
                "SELECT plugin_id,event_type,enabled,updated_at "
                "FROM core_event_subscriptions ORDER BY plugin_id,event_type"))
        finally:
            db.close()

    def subscription_history(self, *, plugin_id=None, limit=100):
        """Return bounded administrative transitions; actor refs are already opaque."""
        if (type(limit) is not int or not 1 <= limit <= 500
                or (plugin_id is not None
                    and (not isinstance(plugin_id, str)
                         or _PLUGIN_ID.fullmatch(plugin_id) is None))):
            raise CoreEventError("invalid subscription history query")
        db = self._connect()
        try:
            if plugin_id is None:
                rows = db.execute("""SELECT id,occurred_at,actor_ref,plugin_id,event_type,action
                    FROM core_event_subscription_audit ORDER BY id DESC LIMIT ?""",
                    (limit,)).fetchall()
            else:
                rows = db.execute("""SELECT id,occurred_at,actor_ref,plugin_id,event_type,action
                    FROM core_event_subscription_audit WHERE plugin_id=?
                    ORDER BY id DESC LIMIT ?""", (plugin_id, limit)).fetchall()
            return tuple(dict(row) for row in rows)
        finally:
            db.close()

    def reconcile_subscriptions(self, plugin_id, *, desired_event_types,
                                approved_event_types, actor_ref):
        """Apply a host-approved manifest projection and audit only actual transitions.

        This is an explicit administrative/lifecycle operation. It is never
        called from application startup, plugin import, or event dispatch.
        Removing a subscription blocks its pending deliveries to prevent later
        re-enabling from replaying events that were revoked in the meantime.
        """
        if not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None:
            raise CoreEventError("invalid plugin ID")
        _text(actor_ref, "subscription actor", 200)
        try:
            approved_values = tuple(approved_event_types)
            desired_values = tuple(desired_event_types)
        except TypeError as exc:
            raise CoreEventError("event subscriptions are invalid") from exc
        if (any(not isinstance(item, str) or _EVENT_TYPE.fullmatch(item) is None
                for item in approved_values + desired_values)
                or len(set(approved_values)) != len(approved_values)
                or len(set(desired_values)) != len(desired_values)):
            raise CoreEventError("event subscriptions are not host-approved")
        approved, desired = frozenset(approved_values), frozenset(desired_values)
        if not desired.issubset(approved):
            raise CoreEventError("event subscriptions are not host-approved")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db = self._connect()
        transitions = []
        try:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT event_type,enabled FROM core_event_subscriptions "
                              "WHERE plugin_id=?", (plugin_id,)).fetchall()
            current = {row["event_type"]: bool(row["enabled"]) for row in rows}
            for event_type in sorted(desired):
                if current.get(event_type) is True:
                    continue
                db.execute("""INSERT INTO core_event_subscriptions
                    (plugin_id,event_type,enabled,updated_at) VALUES(?,?,1,?)
                    ON CONFLICT(plugin_id,event_type) DO UPDATE SET
                      enabled=1,updated_at=excluded.updated_at""",
                    (plugin_id, event_type, now))
                action = "enabled"
                db.execute("""INSERT INTO core_event_subscription_audit
                    (occurred_at,actor_ref,plugin_id,event_type,action)
                    VALUES(?,?,?,?,?)""", (now, actor_ref, plugin_id, event_type, action))
                transitions.append((event_type, action))
            for event_type, was_enabled in sorted(current.items()):
                if not was_enabled or event_type in desired:
                    continue
                db.execute("UPDATE core_event_subscriptions SET enabled=0,updated_at=? "
                           "WHERE plugin_id=? AND event_type=?",
                           (now, plugin_id, event_type))
                db.execute("""UPDATE core_event_deliveries SET state='blocked',
                    lease_owner=NULL,lease_until=NULL,last_error='subscription_revoked'
                    WHERE plugin_id=? AND state IN ('pending','processing') AND event_id IN
                    (SELECT event_id FROM core_event_outbox WHERE event_type=?)""",
                    (plugin_id, event_type))
                db.execute("""INSERT INTO core_event_subscription_audit
                    (occurred_at,actor_ref,plugin_id,event_type,action)
                    VALUES(?,?,?,?, 'disabled')""",
                    (now, actor_ref, plugin_id, event_type))
                transitions.append((event_type, "disabled"))
            db.commit()
            return tuple(transitions)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def set_plugin_enabled(self, plugin_id, enabled):
        """Block further deliveries when the host disables a plugin."""
        if not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None:
            raise CoreEventError("invalid plugin ID")
        if type(enabled) is not bool:
            raise CoreEventError("invalid plugin state")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE core_event_subscriptions SET enabled=?,updated_at=? WHERE plugin_id=?",
                       (int(enabled), now, plugin_id))
            if not enabled:
                db.execute("""UPDATE core_event_deliveries SET state='blocked',
                    lease_owner=NULL,lease_until=NULL,last_error='plugin_disabled'
                    WHERE plugin_id=? AND state IN ('pending','processing')""",
                    (plugin_id,))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def revoke_plugin_subscriptions(self, plugin_id, *, actor_ref):
        """Audit subscription removal and block undelivered events atomically.

        Used by an explicitly composed lifecycle service before physical plugin
        removal. Rows remain disabled as history; reinstall needs a new explicit
        reconciliation to enable subscriptions again.
        """
        if not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None:
            raise CoreEventError("invalid plugin ID")
        _text(actor_ref, "subscription actor", 200)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db = self._connect()
        transitions = []
        try:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT event_type FROM core_event_subscriptions "
                              "WHERE plugin_id=? AND enabled=1 ORDER BY event_type",
                              (plugin_id,)).fetchall()
            for row in rows:
                event_type = row["event_type"]
                db.execute("UPDATE core_event_subscriptions SET enabled=0,updated_at=? "
                           "WHERE plugin_id=? AND event_type=? AND enabled=1",
                           (now, plugin_id, event_type))
                db.execute("INSERT INTO core_event_subscription_audit "
                           "(occurred_at,actor_ref,plugin_id,event_type,action) "
                           "VALUES(?,?,?,?, 'disabled')",
                           (now, actor_ref, plugin_id, event_type))
                transitions.append((event_type, "disabled"))
            db.execute("UPDATE core_event_deliveries SET state='blocked', "
                       "lease_owner=NULL,lease_until=NULL,last_error='plugin_removed' "
                       "WHERE plugin_id=? AND state IN ('pending','processing')",
                       (plugin_id,))
            db.commit()
            return tuple(transitions)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def publish(self, event_type, *, subject_ref, idempotency_key, payload=None,
                producer="core", account_id=None, correlation_id=None,
                schema_version=1):
        """Standalone host publication for events without an existing mutation."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            event_id = emit_on_connection(db, event_type=event_type,
                producer=producer, account_id=account_id, subject_ref=subject_ref,
                payload=payload, idempotency_key=idempotency_key,
                correlation_id=correlation_id, schema_version=schema_version)
            db.commit()
            return event_id
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def dispatch_once(self, plugin_id, handler, *, plugin_active,
                      authorize_event, worker_id="core-event-dispatch",
                      lease_seconds=60, now=None):
        """Deliver one event after commit, rechecking plugin and account access.

        ``plugin_active(plugin_id)`` and ``authorize_event(plugin_id,event)``
        are host-owned checks. A missing, failing, or false check blocks delivery.
        The callback runs outside SQLite transactions; duplicate invocation after
        a crash is possible and must be handled by the consumer using event_id.
        """
        if not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None:
            raise CoreEventError("invalid plugin ID")
        if not callable(handler) or not callable(plugin_active) or not callable(authorize_event):
            raise CoreEventError("event delivery adapters are required")
        worker_id = _text(worker_id, "worker ID", 128)
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise CoreEventError("invalid lease duration")
        current = now or datetime.now(timezone.utc)
        if isinstance(current, str):
            current = datetime.fromisoformat(current)
        if not isinstance(current, datetime):
            raise CoreEventError("invalid dispatch time")
        current = current.astimezone(timezone.utc)
        now_text = current.isoformat(timespec="seconds")
        lease_until = (current + timedelta(seconds=lease_seconds)).isoformat(timespec="seconds")
        lease_token = uuid4().hex
        db = self._connect()
        event = None
        try:
            db.execute("BEGIN IMMEDIATE")
            subscriptions = db.execute("""SELECT event_type FROM core_event_subscriptions
                WHERE plugin_id=? AND enabled=1""", (plugin_id,)).fetchall()
            if not subscriptions:
                db.commit()
                return "empty"
            for subscription in subscriptions:
                db.execute("""INSERT OR IGNORE INTO core_event_deliveries
                    (plugin_id,event_id,state,attempts,available_at,created_at)
                    SELECT ?,event_id,'pending',0,?,? FROM core_event_outbox
                    WHERE event_type=?""",
                    (plugin_id, now_text, now_text, subscription["event_type"]))
            candidate = db.execute("""SELECT d.event_id,o.* FROM core_event_deliveries d
                JOIN core_event_outbox o ON o.event_id=d.event_id
                JOIN core_event_subscriptions s ON s.plugin_id=d.plugin_id
                    AND s.event_type=o.event_type AND s.enabled=1
                WHERE d.plugin_id=? AND d.available_at<=?
                  AND (d.state='pending' OR (d.state='processing' AND d.lease_until<=?))
                ORDER BY o.occurred_at,o.event_id LIMIT 1""",
                (plugin_id, now_text, now_text)).fetchone()
            if candidate is None:
                db.commit()
                return "empty"
            changed = db.execute("""UPDATE core_event_deliveries SET state='processing',
                lease_owner=?,lease_until=?,attempts=attempts+1,last_error=NULL
                WHERE plugin_id=? AND event_id=? AND
                  (state='pending' OR (state='processing' AND lease_until<=?))""",
                (worker_id + ":" + lease_token, lease_until, plugin_id,
                 candidate["event_id"], now_text)).rowcount
            if changed != 1:
                db.rollback()
                return "busy"
            event = _event_from_row(candidate)
            owner = worker_id + ":" + lease_token
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

        try:
            if plugin_active(plugin_id) is not True:
                raise CoreEventError("plugin_disabled")
            if authorize_event(plugin_id, event) is not True:
                raise CoreEventError("event_not_authorized")
            handler(event)
            outcome, error_code = "delivered", None
        except CoreEventError as exc:
            outcome, error_code = "blocked", str(exc)
        except Exception:
            outcome, error_code = "retry", "consumer_failed"

        finished = datetime.now(timezone.utc)
        finished_text = finished.isoformat(timespec="seconds")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT attempts FROM core_event_deliveries
                WHERE plugin_id=? AND event_id=? AND state='processing' AND lease_owner=?""",
                (plugin_id, event.event_id, owner)).fetchone()
            if row is None:
                db.rollback()
                return "lease_lost"
            if outcome == "delivered":
                db.execute("""UPDATE core_event_deliveries SET state='delivered',
                    lease_owner=NULL,lease_until=NULL,last_error=NULL,delivered_at=?
                    WHERE plugin_id=? AND event_id=? AND lease_owner=?""",
                    (finished_text, plugin_id, event.event_id, owner))
            elif outcome == "blocked":
                db.execute("""UPDATE core_event_deliveries SET state='blocked',
                    lease_owner=NULL,lease_until=NULL,last_error=?
                    WHERE plugin_id=? AND event_id=? AND lease_owner=?""",
                    (error_code, plugin_id, event.event_id, owner))
            elif row["attempts"] >= _MAX_ATTEMPTS:
                db.execute("""UPDATE core_event_deliveries SET state='failed',
                    lease_owner=NULL,lease_until=NULL,last_error=?
                    WHERE plugin_id=? AND event_id=? AND lease_owner=?""",
                    (error_code, plugin_id, event.event_id, owner))
            else:
                delay = min(3600, 2 ** min(row["attempts"], 12))
                next_time = (finished + timedelta(seconds=delay)).isoformat(timespec="seconds")
                db.execute("""UPDATE core_event_deliveries SET state='pending',
                    available_at=?,lease_owner=NULL,lease_until=NULL,last_error=?
                    WHERE plugin_id=? AND event_id=? AND lease_owner=?""",
                    (next_time, error_code, plugin_id, event.event_id, owner))
            db.commit()
            return outcome
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def delivery_snapshot(self, plugin_id=None):
        """Administrative read model; callers must apply their own Core policy."""
        db = self._connect()
        try:
            query = """SELECT d.plugin_id,d.event_id,d.state,d.attempts,
                d.available_at,d.last_error,d.created_at,d.delivered_at,
                o.event_type,o.schema_version,o.occurred_at,o.account_id,o.subject_ref
                FROM core_event_deliveries d JOIN core_event_outbox o USING(event_id)"""
            params = ()
            if plugin_id is not None:
                plugin_id = _text(plugin_id, "plugin ID", 64)
                query += " WHERE d.plugin_id=?"
                params = (plugin_id,)
            query += " ORDER BY d.created_at,d.event_id"
            return [dict(row) for row in db.execute(query, params)]
        finally:
            db.close()
