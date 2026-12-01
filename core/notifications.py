"""Host-owned notification records, recipient policy and durable delivery queue.

Plugins publish declared events; this module consumes only host-approved
notification metadata and always re-evaluates membership and permission before
creating or sending a delivery.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
import hashlib
import json
import re
import threading
import time
from uuid import uuid4

from .contracts import NotificationEligibilityContext, NotificationEligibilityDecision


_CHANNELS = frozenset({"in_app", "email"})
_LANGUAGES = frozenset({"pt", "en"})
NOTIFICATION_TEMPLATE_VERSION = "core.notification.generic.v1"


class NotificationError(RuntimeError):
    pass


def notification_variables_valid(policy, variables):
    if not isinstance(variables, dict) or set(variables) - set(policy.get("body_fields", ())):
        return False
    if not set(policy.get("required_body_fields", ())) <= set(variables):
        return False
    return _notification_declared_values_valid(policy, variables)


def notification_payload_valid(policy, payload):
    """Validate declared template values while allowing typed event metadata."""
    if not isinstance(payload, dict):
        return False
    required = policy.get("required_body_fields", ())
    if not set(required) <= set(payload):
        return False
    declared_values = {key: payload[key] for key in policy.get("body_fields", ()) if key in payload}
    return _notification_declared_values_valid(policy, declared_values)


def _notification_declared_values_valid(policy, values):
    declared = policy.get("body_field_types", {})
    for name, value in values.items():
        kind = declared.get(name)
        if kind == "string" and not isinstance(value, str):
            return False
        if kind == "integer" and type(value) is not int:
            return False
        if kind == "number" and type(value) not in {int, float}:
            return False
        if kind == "boolean" and type(value) is not bool:
            return False
        if kind is None and type(value) not in {str, int, float, bool}:
            return False
        if isinstance(value, str) and len(value) > 240:
            return False
    return True


def _render_notification_summary(policy, payload):
    lines = []
    language = "en" if policy.get("_render_language") == "en" else "pt"
    labels = {
        "resource_id": ("Resource" if language == "en" else "Recurso"),
        "status_code": ("Status code" if language == "en" else "C\u00f3digo de estado"),
        "latency_ms": ("Latency (ms)" if language == "en" else "Latência (ms)"),
        "incident_id": ("Incident" if language == "en" else "Incidente"),
        "monitor_id": ("Monitor" if language == "en" else "Monitor"),
    }
    declared_types = policy.get("body_field_types", {})
    for key in policy["body_fields"]:
        if key not in payload:
            continue
        value = payload[key]
        value_type = declared_types.get(key)
        valid = (isinstance(value, str) if value_type == "string" else
                 type(value) is int if value_type == "integer" else
                 type(value) in {int, float} if value_type == "number" else
                 type(value) is bool if value_type == "boolean" else
                 isinstance(value, (str, int, float, bool)))
        if valid:
            lines.append(f"{labels.get(key, key.replace('_', ' ').capitalize())}: {str(value)[:240]}")
    return "\n".join(lines)[:2048]


def _render_notification_html(title, summary):
    # Core owns this small v1 template; all event values are HTML-escaped.
    rows = "".join(f"<li>{escape(line)}</li>" for line in summary.splitlines())
    return ("<!doctype html><html><body><main><h1>" + escape(title) +
            "</h1><ul>" + rows +
            "</ul><footer>47Flare Mission Control</footer></main></body></html>")


@dataclass(frozen=True)
class NotificationDispatchResult:
    events_processed: int
    deliveries_attempted: int
    state: str


class NotificationStore:
    """Tables share the private event DB so event consumption is idempotent."""

    def __init__(self, event_store, *, audit=None):
        self.events = event_store
        self.path = event_store.path
        self.audit = audit
        self.initialize()

    def initialize(self):
        with self.events._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS core_notifications(
                    id TEXT PRIMARY KEY, event_id TEXT NOT NULL, plugin_id TEXT NOT NULL,
                    event_type TEXT NOT NULL, account_id TEXT NOT NULL, recipient_id TEXT NOT NULL,
                    permission TEXT NOT NULL, service_key TEXT NOT NULL DEFAULT '',
                    resource_id TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL, title TEXT NOT NULL, summary TEXT NOT NULL,
                    language TEXT NOT NULL DEFAULT 'pt', in_app_enabled INTEGER NOT NULL DEFAULT 1,
                    email_title TEXT NOT NULL DEFAULT '', email_summary TEXT NOT NULL DEFAULT '',
                    email_language TEXT NOT NULL DEFAULT 'pt',
                    template_version TEXT NOT NULL DEFAULT 'core.notification.generic.v1',
                    created_at REAL NOT NULL,
                    read_at REAL, UNIQUE(event_id,recipient_id,account_id));
                CREATE INDEX IF NOT EXISTS core_notifications_inbox
                    ON core_notifications(recipient_id,account_id,created_at DESC);
                CREATE TABLE IF NOT EXISTS core_notification_deliveries(
                    id TEXT PRIMARY KEY, notification_id TEXT NOT NULL REFERENCES core_notifications(id) ON DELETE CASCADE,
                    channel TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt REAL NOT NULL,
                    last_error TEXT, accepted_at REAL, UNIQUE(notification_id,channel));
                CREATE INDEX IF NOT EXISTS core_notification_due
                    ON core_notification_deliveries(state,next_attempt);
                CREATE TABLE IF NOT EXISTS core_notification_preferences(
                    user_id TEXT NOT NULL, account_id TEXT NOT NULL, plugin_id TEXT NOT NULL,
                    event_type TEXT NOT NULL, channel TEXT NOT NULL, enabled INTEGER NOT NULL,
                    language TEXT NOT NULL DEFAULT 'pt', updated_at REAL NOT NULL,
                    PRIMARY KEY(user_id,account_id,plugin_id,event_type,channel));
                CREATE TABLE IF NOT EXISTS core_notification_mutes(
                    account_id TEXT NOT NULL, plugin_id TEXT NOT NULL, event_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL, channel TEXT NOT NULL, changed_by TEXT NOT NULL,
                    changed_at REAL NOT NULL, PRIMARY KEY(account_id,plugin_id,event_type,resource_id,channel));
                CREATE TABLE IF NOT EXISTS core_notification_config(
                    key TEXT PRIMARY KEY, value TEXT NOT NULL, changed_by TEXT NOT NULL,
                    changed_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS core_notification_audit(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at REAL NOT NULL,
                    actor_ref TEXT NOT NULL, event TEXT NOT NULL, account_ref TEXT NOT NULL,
                    notification_ref TEXT NOT NULL, detail_json TEXT NOT NULL);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(core_notifications)")}
            if "in_app_enabled" not in columns:
                db.execute("ALTER TABLE core_notifications ADD COLUMN in_app_enabled INTEGER NOT NULL DEFAULT 1")
            if "service_key" not in columns:
                db.execute("ALTER TABLE core_notifications ADD COLUMN service_key TEXT NOT NULL DEFAULT ''")
            if "email_title" not in columns:
                db.execute("ALTER TABLE core_notifications ADD COLUMN email_title TEXT NOT NULL DEFAULT ''")
            if "email_summary" not in columns:
                db.execute("ALTER TABLE core_notifications ADD COLUMN email_summary TEXT NOT NULL DEFAULT ''")
            if "email_language" not in columns:
                db.execute("ALTER TABLE core_notifications ADD COLUMN email_language TEXT NOT NULL DEFAULT 'pt'")
            if "template_version" not in columns:
                db.execute("ALTER TABLE core_notifications ADD COLUMN template_version TEXT NOT NULL DEFAULT 'core.notification.generic.v1'")
            db.execute("UPDATE core_notifications SET email_title=title WHERE email_title=''")
            db.execute("UPDATE core_notifications SET email_summary=summary WHERE email_summary=''")
            db.execute("INSERT OR IGNORE INTO core_notification_config(key,value,changed_by,changed_at) VALUES('email_enabled','false','system',?)", (time.time(),))

    @staticmethod
    def _ref(value):
        return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:20]

    def _audit(self, db, actor, event, account, notification="", details=None):
        db.execute("INSERT INTO core_notification_audit(occurred_at,actor_ref,event,account_ref,notification_ref,detail_json) VALUES(?,?,?,?,?,?)",
                   (time.time(), self._ref(actor), event, self._ref(account),
                    self._ref(notification) if notification else "", json.dumps(details or {}, sort_keys=True)))

    def email_enabled(self):
        with self.events._db() as db:
            row = db.execute("SELECT value FROM core_notification_config WHERE key='email_enabled'").fetchone()
            return bool(row and row[0] == "true")

    def consume_test_send_slot(self, actor, *, now=None, limit=5, window=3600):
        """Persistently rate-limit synthetic-only administrative test sends."""
        now = time.time() if now is None else now
        key = "test_send:" + self._ref(actor)
        with self.events._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT value FROM core_notification_config WHERE key=?", (key,)).fetchone()
            try:
                recent = [float(value) for value in json.loads(row[0])] if row else []
            except (ValueError, TypeError):
                recent = []
            recent = [value for value in recent if now - window < value <= now]
            if len(recent) >= limit:
                db.rollback()
                return False
            recent.append(now)
            db.execute("INSERT INTO core_notification_config(key,value,changed_by,changed_at) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,changed_by=excluded.changed_by,changed_at=excluded.changed_at",
                       (key, json.dumps(recent), self._ref(actor), now))
            self._audit(db, actor, "notification.test_send.requested", "synthetic",
                        details={"limit": limit, "window_seconds": window})
            db.commit()
            return True

    def record_worker_heartbeat(self, state="ok"):
        """Persist a sanitized worker heartbeat for the administrative status view."""
        if state not in {"ok", "error"}:
            state = "error"
        now = time.time()
        with self.events._db() as db:
            db.execute("INSERT INTO core_notification_config(key,value,changed_by,changed_at) VALUES('worker_state',?,'system',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,changed_by='system',changed_at=excluded.changed_at",
                       (state, now))
        return now

    def set_email_enabled(self, actor, enabled):
        if type(enabled) is not bool:
            raise ValueError("notification_flag_invalid")
        with self.events._db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO core_notification_config(key,value,changed_by,changed_at) VALUES('email_enabled',?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,changed_by=excluded.changed_by,changed_at=excluded.changed_at",
                       ("true" if enabled else "false", self._ref(actor), time.time()))
            if enabled:
                db.execute("UPDATE core_notification_deliveries SET state='queued',last_error=NULL,next_attempt=? WHERE channel='email' AND state='disabled'",
                           (time.time(),))
            else:
                db.execute("UPDATE core_notification_deliveries SET state='disabled',last_error='channel_disabled' WHERE channel='email' AND state='queued'",
                           ())
            self._audit(db, actor, "notification.email_channel_changed", "global", details={"enabled": enabled})
            db.commit()

    def preference(self, user_id, account_id, plugin_id, event_type, channel):
        with self.events._db() as db:
            row = db.execute("SELECT enabled,language FROM core_notification_preferences WHERE user_id=? AND account_id=? AND plugin_id=? AND event_type=? AND channel=?",
                             (user_id, account_id, plugin_id, event_type, channel)).fetchone()
            if row is None and account_id != "*":
                row = db.execute("SELECT enabled,language FROM core_notification_preferences WHERE user_id=? AND account_id='*' AND plugin_id=? AND event_type=? AND channel=?",
                                 (user_id, plugin_id, event_type, channel)).fetchone()
            if row:
                return bool(row["enabled"]), row["language"]
        return (channel == "in_app", "pt")

    def global_language(self, user_id):
        """Return the recipient's last Core-resolved locale, if available."""
        with self.events._db() as db:
            try:
                row = db.execute("SELECT resolved_language FROM core_user_preferences WHERE subject_id=? AND language IN ('pt-PT','en')",
                                 (user_id,)).fetchone()
            except Exception:
                # Older Core DB snapshots may predate the additive preferences table.
                return None
        value = row[0] if row else None
        return value if value in {"pt-PT", "en"} else None

    def set_preference(self, user_id, account_id, plugin_id, event_type, channel,
                       enabled, language="pt"):
        if (channel not in _CHANNELS or type(enabled) is not bool
                or language not in _LANGUAGES):
            raise ValueError("notification_preference_invalid")
        with self.events._db() as db:
            db.execute("INSERT INTO core_notification_preferences(user_id,account_id,plugin_id,event_type,channel,enabled,language,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(user_id,account_id,plugin_id,event_type,channel) DO UPDATE SET enabled=excluded.enabled,language=excluded.language,updated_at=excluded.updated_at",
                       (user_id, account_id, plugin_id, event_type, channel,
                        int(enabled), language, time.time()))
            self._audit(db, user_id, "notification.preference_changed", account_id,
                        details={"plugin": plugin_id, "event": event_type,
                                 "channel": channel, "enabled": enabled})

    def audit_delivery(self, actor, event, account_id, notification_id, error=None, *,
                       language=None, template_version=NOTIFICATION_TEMPLATE_VERSION):
        with self.events._db() as db:
            details = {"template_version": template_version}
            if language in _LANGUAGES:
                details["language"] = language
            if error:
                details["error_code"] = error
            self._audit(db, actor or "system:notification-worker", event, account_id,
                        notification_id, details)

    def audit_event(self, event, account_id, *, plugin_id="", event_type="", reason_code=""):
        with self.events._db() as db:
            self._audit(db, "system:notification-worker", event, account_id,
                        details={"plugin": plugin_id, "type": event_type,
                                 **({"reason_code": reason_code} if reason_code else {})})

    def is_muted(self, account_id, plugin_id, event_type, resource_id, channel):
        with self.events._db() as db:
            row = db.execute("SELECT 1 FROM core_notification_mutes WHERE account_id IN (?, '*') AND plugin_id IN (?, '*') AND event_type IN (?, '*') AND resource_id IN (?, '*') AND channel IN (?, '*') LIMIT 1",
                             (account_id, plugin_id, event_type, resource_id or "", channel)).fetchone()
            return row is not None

    def set_mute(self, actor, account_id, plugin_id, event_type, resource_id, channel):
        if channel not in {*_CHANNELS, "*"}:
            raise ValueError("notification_channel_invalid")
        values = (account_id or "*", plugin_id or "*", event_type or "*",
                  resource_id or "*", channel, self._ref(actor), time.time())
        with self.events._db() as db:
            db.execute("INSERT OR REPLACE INTO core_notification_mutes VALUES(?,?,?,?,?,?,?)", values)
            self._audit(db, actor, "notification.muted", account_id or "global", details={
                "plugin": plugin_id or "*", "event": event_type or "*", "channel": channel})

    def clear_mute(self, actor, account_id, plugin_id, event_type, resource_id, channel):
        with self.events._db() as db:
            changed = db.execute("DELETE FROM core_notification_mutes WHERE account_id=? AND plugin_id=? AND event_type=? AND resource_id=? AND channel=?",
                                 (account_id or "*", plugin_id or "*", event_type or "*",
                                  resource_id or "*", channel)).rowcount
            if changed:
                self._audit(db, actor, "notification.unmuted", account_id or "global", details={
                    "plugin": plugin_id or "*", "event": event_type or "*", "channel": channel})
            return changed > 0

    def list_mutes(self, *, limit=100):
        with self.events._db() as db:
            return tuple(dict(row) for row in db.execute("""SELECT account_id,plugin_id,event_type,
                resource_id,channel,changed_at FROM core_notification_mutes
                ORDER BY changed_at DESC LIMIT ?""", (limit,)).fetchall())

    def list_for_user(self, user_id, account_id, *, limit=100):
        with self.events._db() as db:
            return tuple(dict(row) for row in db.execute("""SELECT id,plugin_id,event_type,
                account_id,severity,title,summary,language,created_at,read_at FROM core_notifications
                WHERE recipient_id=? AND account_id=? AND in_app_enabled=1 ORDER BY created_at DESC LIMIT ?""",
                (user_id, account_id, limit)).fetchall())

    def list_for_admin(self, user_id, *, limit=100):
        with self.events._db() as db:
            return tuple(dict(row) for row in db.execute("""SELECT id,plugin_id,event_type,
                account_id,severity,title,summary,language,created_at,read_at FROM core_notifications
                WHERE recipient_id=? AND in_app_enabled=1 ORDER BY created_at DESC LIMIT ?""",
                (user_id, limit)).fetchall())

    def mark_read(self, user_id, account_id, notification_id):
        with self.events._db() as db:
            changed = db.execute("UPDATE core_notifications SET read_at=? WHERE id=? AND recipient_id=? AND account_id=? AND read_at IS NULL",
                                 (time.time(), notification_id, user_id, account_id)).rowcount == 1
            if changed:
                self._audit(db, user_id, "notification.read", account_id, notification_id)
            return changed

    def mark_read_for_admin(self, user_id, notification_id):
        with self.events._db() as db:
            changed = db.execute("UPDATE core_notifications SET read_at=? WHERE id=? AND recipient_id=? AND read_at IS NULL",
                                 (time.time(), notification_id, user_id)).rowcount == 1
            if changed:
                row = db.execute("SELECT account_id FROM core_notifications WHERE id=? AND recipient_id=?",
                                 (notification_id, user_id)).fetchone()
                self._audit(db, user_id, "notification.read", row[0], notification_id)
            return changed

    def admin_status(self, *, limit=100):
        with self.events._db() as db:
            counts = {row["state"]: row["n"] for row in db.execute(
                "SELECT state,COUNT(*) n FROM core_notification_deliveries GROUP BY state")}
            events = tuple(dict(row) for row in db.execute("""SELECT event_id,plugin_id,account_id,
                event_type,status,attempts,last_error,created_at FROM plugin_event_outbox
                ORDER BY created_at DESC LIMIT ?""", (limit,)).fetchall())
            deliveries = tuple(dict(row) for row in db.execute("""SELECT d.id,d.channel,d.state,
                d.attempts,d.next_attempt,d.last_error,d.accepted_at,n.plugin_id,n.event_type,n.account_id,
                n.email_language,n.template_version
                FROM core_notification_deliveries d JOIN core_notifications n ON n.id=d.notification_id
                ORDER BY d.next_attempt DESC LIMIT ?""", (limit,)).fetchall())
            heartbeat = db.execute("SELECT value,changed_at FROM core_notification_config WHERE key='worker_state'").fetchone()
            last_seen = heartbeat["changed_at"] if heartbeat else None
            return {"email_enabled": self.email_enabled(), "delivery_counts": counts,
                    "worker_state": heartbeat["value"] if heartbeat else "unknown",
                    "worker_last_seen": last_seen,
                    "worker_last_seen_utc": (datetime.fromtimestamp(
                        last_seen, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                        if last_seen is not None else None),
                    "events": events, "deliveries": deliveries,
                    "mutes": self.list_mutes(limit=limit)}

    def _enqueue_event(self, event, policy, recipients, *, email_enabled):
        payload = event["payload"]
        suppression = policy["suppression_field"]
        if payload.get(suppression) is True:
            return 0
        resource_id = payload.get(policy["resource_field"], "")
        resource_id = str(resource_id)[:160] if resource_id is not None else ""
        created = 0
        for recipient in recipients:
            if recipient.get("status") != "active":
                continue
            user_id = recipient["id"]
            in_app, in_app_language = self.preference(user_id, event["account_id"],
                                                      event["plugin_id"], event["type"], "in_app")
            email, email_language = self.preference(user_id, event["account_id"],
                                                     event["plugin_id"], event["type"], "email")
            global_language = self.global_language(user_id)
            language = global_language or in_app_language
            if global_language is not None:
                email_language = global_language
            else:
                account_language = None
                resolver = getattr(self, "account_email_language_resolver", None)
                if callable(resolver):
                    try:
                        account_language = resolver(user_id, event["account_id"])
                    except Exception:
                        # Language fallback must never block notification enqueue.
                        account_language = None
                email_language = account_language or email_language
            in_app = in_app and "in_app" in policy["channels"]
            email_muted = self.is_muted(event["account_id"], event["plugin_id"],
                                        event["type"], resource_id, "email")
            wants_email = email and "email" in policy["channels"] and not email_muted
            email = wants_email and bool(recipient.get("email"))
            email_unavailable = (wants_email
                                 and not recipient.get("email") and email_enabled)
            if not in_app and not email:
                continue
            if in_app and self.is_muted(event["account_id"], event["plugin_id"], event["type"], resource_id, "in_app"):
                in_app = False
            if not in_app and not email:
                continue
            title = policy["title"].get("en" if language == "en" else "pt", policy["title"]["pt"])
            summary_policy = {**policy, "_render_language": "en" if language == "en" else "pt"}
            summary_text = _render_notification_summary(summary_policy, payload)
            email_locale = "en" if email_language in {"en", "en-US", "en-GB"} else "pt"
            email_title = policy["title"].get(email_locale, policy["title"]["pt"])
            email_text = _render_notification_summary(
                {**policy, "_render_language": email_locale}, payload)
            notification_id = uuid4().hex
            with self.events._db() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT OR IGNORE INTO core_notifications(id,event_id,plugin_id,event_type,account_id,recipient_id,permission,service_key,resource_id,severity,title,summary,language,in_app_enabled,email_title,email_summary,email_language,template_version,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (notification_id,event["id"],event["plugin_id"],event["type"],
                            event["account_id"],user_id,policy["permission"],policy["service_key"],resource_id,
                            policy["severity"],title,summary_text,language,int(in_app),email_title,
                             email_text,email_locale,NOTIFICATION_TEMPLATE_VERSION,time.time()))
                existing = db.execute("SELECT id FROM core_notifications WHERE event_id=? AND recipient_id=? AND account_id=?",
                                      (event["id"], user_id, event["account_id"])).fetchone()
                if existing:
                    notification_id = existing[0]
                    if email:
                        db.execute("INSERT OR IGNORE INTO core_notification_deliveries(id,notification_id,channel,state,next_attempt) VALUES(?,?, 'email',?,?)",
                                   (uuid4().hex, notification_id,
                                    "queued" if email_enabled else "disabled",
                                    time.time()))
                    elif email_unavailable:
                        db.execute("INSERT OR IGNORE INTO core_notification_deliveries(id,notification_id,channel,state,next_attempt,last_error) VALUES(?,?, 'email','failed',?,'recipient_address_unavailable')",
                                   (uuid4().hex, notification_id, time.time()))
                    created += 1
                db.commit()
        return created


class NotificationDispatcher:
    def __init__(self, event_store, notification_store, administration, mailer,
                 *, policies, active_plugins, delivery_guards=None,
                 resource_registry=None, active_plugin=None, audit=None, max_attempts=8):
        self.events = event_store
        self.store = notification_store
        self.administration = administration
        self.store.account_email_language_resolver = getattr(
            administration, "account_email_language_for_user", None)
        self.mailer = mailer
        self.policies = {item["event"]: (plugin_id, dict(item))
                         for plugin_id, declarations in policies.items()
                         for item in declarations}
        self.active_plugins = frozenset(active_plugins)
        self.delivery_guards = dict(delivery_guards or {})
        self._guard_slots = threading.BoundedSemaphore(2)
        self._guard_timeout_seconds = 1.0
        self.resource_registry = resource_registry
        self.active_plugin = active_plugin or (lambda plugin_id: plugin_id in self.active_plugins)
        self.audit = audit
        self.max_attempts = max_attempts

    def run_once(self, *, event_limit=20, delivery_limit=20, now=None):
        now = time.time() if now is None else now
        processed = self.process_pending_events(event_limit=event_limit)
        attempts = self._deliver_due(delivery_limit=delivery_limit, now=now)
        return NotificationDispatchResult(processed, attempts, "ok")

    def process_pending_events(self, *, event_limit=20):
        processed = 0
        events = (self.events.pending(limit=event_limit, event_types=tuple(self.policies))
                  if self.policies else ())
        for event in events:
            plugin_policy = self.policies.get(event["event_type"])
            if plugin_policy is None or plugin_policy[0] != event["plugin_id"]:
                continue
            if event["plugin_id"] not in self.active_plugins:
                self.events.fail(event["event_id"], "source_plugin_inactive")
                continue
            plugin_id, policy = plugin_policy
            if not self.administration.notification_service_active(
                    event["account_id"], plugin_id, policy["service_key"],
                    event.get("service_id") or None if policy.get("delivery_guard") else None):
                self.events.fail(event["event_id"], "notification_service_inactive")
                continue
            if event.get("permission") != policy["permission"]:
                self.events.fail(event["event_id"], "event_permission_mismatch")
                continue
            eligible, reason = self._check_eligibility(
                policy, event, plugin_id=plugin_id, channel="in_app")
            if not eligible:
                self.events.fail(event["event_id"], "notification_suppressed_" + reason)
                self._audit_suppression(event["account_id"], plugin_id,
                                         event["event_type"], policy, reason)
                processed += 1
                continue
            if policy.get("admin_recipients") is None:
                recipients = self.administration.notification_recipients(
                    event["account_id"], policy["permission"])
            else:
                recipients = self.administration.notification_recipients(
                    event["account_id"], policy["permission"],
                    admin_recipients=policy["admin_recipients"])
            created = []
            def enqueue_if_still_eligible(item, p=policy, r=recipients, source=event):
                # Revalidate after the outbox row is claimed and directly before
                # inserting inbox/delivery records, closing the queueing window.
                current, current_reason = self._check_eligibility(
                    p, source, plugin_id=plugin_id, channel="in_app")
                if not current:
                    self.events.suppress_delivering(
                        source["event_id"], "notification_suppressed_" + current_reason)
                    self._audit_suppression(source["account_id"], plugin_id,
                                            source["event_type"], p, current_reason)
                    created.append(-1)
                    return
                created.append(self.store._enqueue_event(
                    item, p, r, email_enabled=self.store.email_enabled()))
            delivered = self.events.deliver(event["event_id"], enqueue_if_still_eligible)
            if delivered and created and created[0] == 0:
                self.store.audit_event("notification.no_recipients", event["account_id"],
                                       plugin_id=plugin_id, event_type=event["event_type"])
            processed += 1
        return processed

    def _deliver_due(self, *, delivery_limit, now):
        rows = self.events.pending_notifications(now, delivery_limit)
        attempts = 0
        for delivery in rows:
            if delivery["plugin_id"] not in self.active_plugins:
                self._delivery_state(delivery, "cancelled", "source_plugin_inactive")
                continue
            policy_pair = self.policies.get(delivery["event_type"])
            if (policy_pair is None or policy_pair[0] != delivery["plugin_id"]
                    or policy_pair[1].get("permission") != delivery["permission"]
                    or policy_pair[1].get("service_key") != delivery["service_key"]):
                self._delivery_state(delivery, "cancelled", "notification_policy_inactive")
                continue
            policy = policy_pair[1]
            if not self.administration.notification_service_active(
                    delivery["account_id"], delivery["plugin_id"], delivery["service_key"]):
                self._delivery_state(delivery, "cancelled", "notification_service_inactive")
                continue
            if not self.store.email_enabled():
                self._delivery_state(delivery, "disabled", "channel_disabled")
                continue
            if self.store.is_muted(delivery["account_id"], delivery["plugin_id"],
                                   delivery["event_type"], delivery["resource_id"], "email"):
                self._delivery_state(delivery, "cancelled", "administratively_muted")
                continue
            if policy.get("admin_recipients") is None:
                current = self.administration.notification_recipients(
                    delivery["account_id"], delivery["permission"])
            else:
                current = self.administration.notification_recipients(
                    delivery["account_id"], delivery["permission"],
                    admin_recipients=policy["admin_recipients"])
            recipient = next((item for item in current if item["id"] == delivery["recipient_id"]), None)
            if recipient is None:
                self._delivery_state(delivery, "cancelled", "recipient_no_longer_authorized")
                continue
            enabled, _lang = self.store.preference(delivery["recipient_id"], delivery["account_id"],
                                                    delivery["plugin_id"], delivery["event_type"], "email")
            if not enabled:
                self._delivery_state(delivery, "cancelled", "recipient_preference_disabled")
                continue
            if not self.events.claim_notification_delivery(delivery["id"]):
                continue
            event = self.events.notification_event_context(delivery["notification_id"])
            eligible, reason = self._check_eligibility(
                policy, event, plugin_id=delivery["plugin_id"], channel="email")
            if not eligible:
                self._delivery_state(delivery, "cancelled", "eligibility_" + reason)
                self._audit_suppression(delivery["account_id"], delivery["plugin_id"],
                                        delivery["event_type"], policy, reason)
                continue
            attempts += 1
            result = self.mailer.send_notification(
                recipient=recipient["email"], title=delivery.get("email_title") or delivery["title"],
                summary=delivery.get("email_summary") or delivery["summary"],
                html_body=_render_notification_html(
                    delivery.get("email_title") or delivery["title"],
                    delivery.get("email_summary") or delivery["summary"]),
                notification_id=delivery["notification_id"])
            state = getattr(result, "state", "uncertain")
            error = getattr(result, "error_code", None)
            count = delivery["attempts"] + 1
            self.store.audit_delivery("system:notification-worker", "notification.delivery.attempted",
                                      delivery["account_id"], delivery["notification_id"],
                                      language=delivery.get("email_language"),
                                      template_version=delivery.get("template_version"))
            if state == "accepted":
                self._delivery_state(delivery, "accepted", None, accepted_at=now)
            elif state == "temporary" and count < self.max_attempts:
                delay = min(3600, 15 * (2 ** min(count - 1, 8)))
                self._delivery_state(delivery, "queued", error or "smtp_temporary", next_attempt=now + delay)
            elif state == "permanent" or (state == "temporary" and count >= self.max_attempts):
                self._delivery_state(delivery, "failed", error or "smtp_permanent")
            else:
                self._delivery_state(delivery, "uncertain", error or "smtp_result_uncertain")
        return attempts

    def _audit_suppression(self, account_id, plugin_id, event_type, policy, reason):
        self.store.audit_event("notification.suppressed", account_id,
                               plugin_id=plugin_id, event_type=event_type,
                               reason_code=reason)
        if self.audit is not None:
            try:
                self.audit.emit("notification.suppressed", {
                    "category": "operations", "result": "blocked",
                    "severity": "warning", "reason_code": reason,
                    "metadata": {"service": policy.get("service_key", "notification")}})
            except Exception:
                # The durable notification audit above remains the fallback;
                # never turn a suppression into a delivery because MC-LOGS is down.
                pass

    def _check_eligibility(self, policy, event, *, plugin_id, channel="in_app"):
        guard_id = policy.get("delivery_guard") if isinstance(policy, dict) else None
        if not guard_id:
            return True, "eligible"
        guard = self.delivery_guards.get(event.get("event_type")) if isinstance(event, dict) else None
        if not callable(guard):
            return False, "guard_unavailable"
        try:
            payload = event.get("payload")
            if payload is None and isinstance(event.get("payload_json"), str):
                payload = json.loads(event["payload_json"])
            if not isinstance(payload, dict):
                return False, "event_invalid"
            service_id = event.get("service_id")
            if not isinstance(service_id, str) or not service_id:
                return False, "service_inactive"
            notification_ref = payload.get("notification_ref")
            if not isinstance(notification_ref, str) or not notification_ref or len(notification_ref) > 160:
                return False, "invalid_reference"
            resource_value = payload.get(policy.get("resource_field", ""), "")
            resource_type = policy.get("resource_type")
            if (not isinstance(resource_type, str) or not resource_type
                    or not isinstance(resource_value, str) or not resource_value
                    or self.resource_registry is None
                    or not callable(getattr(self.resource_registry, "is_active_resource", None))
                    or self.resource_registry.is_active_resource(
                        account_id=event.get("account_id"), plugin_id=plugin_id,
                        service_id=service_id, resource_type=resource_type,
                        resource_id=resource_value, active_plugin=self.active_plugin) is not True):
                return False, "resource_unavailable"
            context = NotificationEligibilityContext(
                event_id=str(event.get("event_id", "")), plugin_id=plugin_id,
                account_id=str(event.get("account_id", "")),
                event_type=str(event.get("event_type", "")),
                service_key=str(policy.get("service_key", "")),
                service_id=service_id,
                permission=str(policy.get("permission", "")),
                resource_id=resource_value,
                notification_ref=notification_ref, channel=channel)
            decision, guard_error = self._run_guard(guard, context)
            if guard_error:
                return False, guard_error
        except Exception:
            return False, "guard_error"
        allowed_codes = {"eligible", "resource_closed", "resource_changed",
                         "resource_unavailable", "service_inactive", "account_inactive",
                         "expired", "invalid_reference"}
        if (type(decision) is not NotificationEligibilityDecision
                or type(decision.eligible) is not bool
                or type(decision.code) is not str
                or decision.code not in allowed_codes
                or (decision.eligible and decision.code != "eligible")
                or (not decision.eligible and decision.code == "eligible")):
            return False, "guard_result_invalid"
        return decision.eligible, decision.code

    def _run_guard(self, guard, context):
        """Run a trusted read-only guard with bounded concurrency and a deadline."""
        if not self._guard_slots.acquire(blocking=False):
            return None, "guard_busy"
        completed = threading.Event()
        result = {}
        def invoke():
            try:
                result["decision"] = guard(context)
            except Exception:
                result["error"] = "guard_error"
            finally:
                self._guard_slots.release()
                completed.set()
        thread = threading.Thread(target=invoke, name="notification-eligibility-guard",
                                  daemon=True)
        try:
            thread.start()
        except Exception:
            self._guard_slots.release()
            return None, "guard_error"
        if not completed.wait(self._guard_timeout_seconds):
            return None, "guard_timeout"
        return result.get("decision"), result.get("error")

    def _delivery_state(self, delivery, state, error=None, **kwargs):
        self.events.set_notification_delivery(delivery["id"], state, error, **kwargs)
        self.store.audit_delivery("system:notification-worker", "notification.delivery." + state,
                                  delivery["account_id"], delivery["notification_id"], error,
                                  language=delivery.get("email_language"),
                                  template_version=delivery.get("template_version"))
