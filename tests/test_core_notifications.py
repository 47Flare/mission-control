import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.contracts import (AuthorizationDecision, ClientContext, Identity,
                            NotificationEligibilityDecision)
from core.notifications import NotificationDispatcher, NotificationStore
from core.plugin_events import SQLitePluginEventOutbox
from core.plugin_registry import PluginManifestError, manifest_from_mapping
from core.transactional_mail import CoreTransactionalMailer


EVENT = "demo.incident.opened"
POLICY = {
    "event": EVENT, "permission": "demo:view", "service_key": "demo.inventory",
    "severity": "warning", "title": {"pt": "Incidente", "en": "Incident"},
    "body_fields": ["resource_id", "status_code"],
    "channels": ["in_app", "email"], "suppression_field": "suppressed",
    "resource_field": "resource_id",
}


def manifest(**overrides):
    data = {"name": "demo", "version": "1.0.0", "entrypoint": "demo:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0", "permissions": ["demo:view"],
            "services": ["demo.inventory"], "events": [EVENT],
            "notification_events": [POLICY]}
    data.update(overrides)
    if ("resource_registry" not in data
            and any(item.get("resource_type") for item in data.get("notification_events", ()))):
        resource_type = next(item["resource_type"] for item in data["notification_events"]
                             if item.get("resource_type"))
        data["resource_registry"] = {"version": 1,
            "types": [{"id": resource_type, "version": "1.0.0", "metadata": {}}],
            "relations": []}
    return manifest_from_mapping(data)


class IdentityPort:
    identity = Identity("client-a", "acct-a", "client")
    def current_identity(self): return self.identity


class AuthorizationPort:
    allowed = True
    def authorize(self, _request): return AuthorizationDecision(self.allowed)


class AdminStub:
    def __init__(self):
        self.allowed = True
        self.service_active = True
        self.recipients = [{"id": "client-a", "email": "synthetic@example.test",
                            "status": "active", "role": "client"}]
    def notification_recipients(self, account, permission, *, admin_recipients=None):
        if account != "acct-a" or permission != "demo:view" or not self.allowed:
            return ()
        return tuple(self.recipients)
    def notification_service_active(self, account, plugin, service, service_id=None):
        return (self.service_active and (account, plugin, service) ==
                ("acct-a", "demo", "demo.inventory")
                and service_id in {None, "svc-a"})


class FakeMailer:
    def __init__(self, results=None):
        self.results = list(results or [SimpleNamespace(state="accepted")])
        self.calls = []
    def send_notification(self, **kwargs):
        self.calls.append(kwargs)
        return self.results.pop(0) if self.results else SimpleNamespace(state="accepted")


class ActiveResourceRegistry:
    def is_active_resource(self, *, account_id, plugin_id, service_id,
                           resource_type, resource_id, active_plugin):
        return (account_id == "acct-a" and plugin_id == "demo" and service_id == "svc-a"
                and resource_type == "financial-ledger" and resource_id == "registry-ledger-a"
                and active_plugin(plugin_id) is True)


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        path = Path(self.temp.name) / "events.sqlite3"
        self.identity = IdentityPort()
        self.authorization = AuthorizationPort()
        self.context = ClientContext("acct-a", "acct-a")
        self.active_accounts = {"acct-a", "acct-b"}
        self.events = SQLitePluginEventOutbox(
            path, identity=self.identity, authorization=self.authorization,
            client_context=lambda: self.context,
            account_is_active=lambda account: account in self.active_accounts,
            resolve_service_id=lambda account, service, plugin: (
                "svc-a" if (account, service, plugin) ==
                ("acct-a", "demo.inventory", "demo") else None),
            service_is_active=lambda account, service, plugin: (
                account == "acct-a" and service == "svc-a" and plugin == "demo"))
        self.notifications = NotificationStore(self.events)
        self.admin = AdminStub()
        self.mailer = FakeMailer()
        self.dispatcher = NotificationDispatcher(
            self.events, self.notifications, self.admin, self.mailer,
            policies={"demo": (POLICY,)}, active_plugins={"demo"})

    def tearDown(self):
        self.temp.cleanup()

    def publish(self, key="synthetic-incident-1", payload=None):
        view = self.events.for_plugin("demo", (EVENT,), ("demo:view",), (POLICY,))
        return view.publish(EVENT, idempotency_key=key, permission="demo:view",
                            payload=payload or {"resource_id": "synthetic-resource", "status_code": 503})

    def queue_email(self, event_id):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        # Enqueue event after toggling the explicit opt-in.
        self.dispatcher.run_once()
        return event_id

    def test_manifest_notification_contract_and_rejection_cases(self):
        parsed = manifest()
        self.assertEqual(parsed.notification_events[0]["event"], EVENT)
        with self.assertRaises(PluginManifestError):
            manifest(notification_events=[{**POLICY, "event": "other.event"}])
        with self.assertRaises(PluginManifestError):
            manifest(notification_events=[{**POLICY, "permission": "admin:users"}])
        with self.assertRaises(PluginManifestError):
            manifest(notification_events=[{**POLICY, "channels": ["push"]}])
        approved_declaration = {**POLICY, "delivery_guard": "accounting.notice.eligibility",
                                "admin_recipients": "active_superadmins",
                                "resource_type": "financial-ledger"}
        parsed = manifest(notification_events=[approved_declaration])
        self.assertEqual(parsed.notification_events[0]["delivery_guard"],
                         "accounting.notice.eligibility")
        with self.assertRaises(PluginManifestError):
            manifest(notification_events=[{**approved_declaration,
                                           "admin_recipients": "all_users"}])
        with self.assertRaises(PluginManifestError):
            manifest(notification_events=[approved_declaration], resource_registry={
                "version": 1, "types": [], "relations": []})

    def test_delivery_guard_suppresses_closed_resource_before_inbox_creation(self):
        policy = {**POLICY, "delivery_guard": "accounting.notice.eligibility",
                  "admin_recipients": "none", "resource_type": "financial-ledger"}
        self.publish(payload={"resource_id": "synthetic-resource", "status_code": 503,
                              "resource_id": "registry-ledger-a",
                              "notification_ref": "notice-synthetic-001"})
        self.dispatcher = NotificationDispatcher(
            self.events, self.notifications, self.admin, self.mailer,
            policies={"demo": (policy,)}, active_plugins={"demo"},
            resource_registry=ActiveResourceRegistry(),
            delivery_guards={EVENT: lambda context: self._assert_minimal_guard_context(context)})
        result = self.dispatcher.run_once()
        self.assertEqual(result.events_processed, 1)
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())
        with self.events._db() as db:
            row = db.execute("SELECT status,last_error FROM plugin_event_outbox").fetchone()
            audit = db.execute("SELECT detail_json FROM core_notification_audit "
                               "WHERE event='notification.suppressed'").fetchone()
        self.assertEqual(tuple(row), ("failed", "notification_suppressed_resource_closed"))
        self.assertIn('"reason_code": "resource_closed"', audit["detail_json"])

    def _assert_minimal_guard_context(self, context):
        self.assertEqual(context.account_id, "acct-a")
        self.assertEqual(context.resource_id, "registry-ledger-a")
        self.assertEqual(context.notification_ref, "notice-synthetic-001")
        self.assertEqual(context.channel, "in_app")
        self.assertFalse(hasattr(context, "payload"))
        return NotificationEligibilityDecision(False, "resource_closed")

    def test_delivery_guard_is_rechecked_before_email_handoff(self):
        policy = {**POLICY, "delivery_guard": "accounting.notice.eligibility",
                  "admin_recipients": "active_superadmins", "resource_type": "financial-ledger"}
        allowed = {"value": True}
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        self.publish(payload={"resource_id": "registry-ledger-a", "status_code": 503,
                              "notification_ref": "notice-synthetic-002"})
        self.dispatcher = NotificationDispatcher(
            self.events, self.notifications, self.admin, self.mailer,
            policies={"demo": (policy,)}, active_plugins={"demo"},
            resource_registry=ActiveResourceRegistry(),
            delivery_guards={EVENT: lambda _context: NotificationEligibilityDecision(
                allowed["value"], "eligible" if allowed["value"] else "resource_changed")})
        self.dispatcher.process_pending_events()
        allowed["value"] = False
        self.dispatcher._deliver_due(delivery_limit=20, now=time.time() + 5)
        self.assertEqual(self.mailer.calls, [])
        with self.events._db() as db:
            state = db.execute("SELECT state FROM core_notification_deliveries").fetchone()[0]
        self.assertEqual(state, "cancelled")

    def test_guard_failure_or_unapproved_guard_fails_closed(self):
        policy = {**POLICY, "delivery_guard": "accounting.notice.eligibility",
                  "resource_type": "financial-ledger"}
        self.publish(payload={"resource_id": "registry-ledger-a", "status_code": 503,
                              "notification_ref": "notice-synthetic-003"})
        self.dispatcher = NotificationDispatcher(
            self.events, self.notifications, self.admin, self.mailer,
            policies={"demo": (policy,)}, active_plugins={"demo"})
        self.dispatcher.run_once()
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())
        with self.events._db() as db:
            self.assertEqual(db.execute("SELECT last_error FROM plugin_event_outbox").fetchone()[0],
                             "notification_suppressed_guard_unavailable")

    def test_authorized_event_generates_account_scoped_in_app_notification(self):
        self.publish()
        result = self.dispatcher.run_once()
        self.assertEqual(result.events_processed, 1)
        rows = self.notifications.list_for_user("client-a", "acct-a")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "warning")
        self.assertEqual(rows[0]["summary"], "Recurso: synthetic-resource\nC\u00f3digo de estado: 503")
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-b"), ())

    def test_plugin_can_poll_only_sanitized_status_for_its_authorized_account(self):
        event_id = self.publish(key="status-synthetic-001")
        self.dispatcher.run_once()
        view = self.events.for_plugin("demo", (EVENT,), ("demo:view",), (POLICY,))
        status = view.notification_status(event_id)
        self.assertEqual(status, {"event_type": EVENT, "state": "accepted",
                                  "reason_code": None, "channels": {"in_app": "accepted"}})
        self.context = ClientContext("acct-a", "acct-b")
        self.assertIsNone(view.notification_status(event_id))
        self.context = ClientContext("acct-a", "acct-a")
        self.authorization.allowed = False
        with self.assertRaises(PermissionError):
            view.notification_status(event_id)

    def test_plugin_status_reports_suppression_reason_without_event_payload(self):
        policy = {**POLICY, "delivery_guard": "accounting.notice.eligibility",
                  "admin_recipients": "none", "resource_type": "financial-ledger"}
        event_id = self.publish(key="status-synthetic-002", payload={
            "resource_id": "registry-ledger-a", "notification_ref": "notice-synthetic-004"})
        self.dispatcher = NotificationDispatcher(
            self.events, self.notifications, self.admin, self.mailer,
            policies={"demo": (policy,)}, active_plugins={"demo"},
            resource_registry=ActiveResourceRegistry(),
            delivery_guards={EVENT: lambda _context: NotificationEligibilityDecision(
                False, "resource_closed")})
        self.dispatcher.run_once()
        view = self.events.for_plugin("demo", (EVENT,), ("demo:view",), (policy,))
        status = view.notification_status(event_id)
        self.assertEqual(status["state"], "suppressed")
        self.assertEqual(status["reason_code"], "resource_closed")
        self.assertEqual(set(status), {"event_type", "state", "reason_code", "channels"})

    def test_delivery_guard_rechecks_after_outbox_claim_before_inbox_creation(self):
        policy = {**POLICY, "delivery_guard": "accounting.notice.eligibility",
                  "admin_recipients": "none", "resource_type": "financial-ledger"}
        event_id = self.publish(key="status-synthetic-003", payload={
            "resource_id": "registry-ledger-a", "notification_ref": "notice-synthetic-005"})
        calls = {"count": 0}
        def guard(_context):
            calls["count"] += 1
            return NotificationEligibilityDecision(
                calls["count"] == 1,
                "eligible" if calls["count"] == 1 else "resource_changed")
        class AuditRecorder:
            def __init__(self): self.events = []
            def emit(self, event, fields): self.events.append((event, fields))
        audit = AuditRecorder()
        self.dispatcher = NotificationDispatcher(
            self.events, self.notifications, self.admin, self.mailer,
            policies={"demo": (policy,)}, active_plugins={"demo"},
            resource_registry=ActiveResourceRegistry(), delivery_guards={EVENT: guard},
            audit=audit)
        self.dispatcher.run_once()
        self.assertEqual(calls["count"], 2)
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())
        with self.events._db() as db:
            row = db.execute("SELECT status,last_error FROM plugin_event_outbox WHERE event_id=?",
                             (event_id,)).fetchone()
        self.assertEqual(tuple(row), ("failed", "notification_suppressed_resource_changed"))
        self.assertEqual(audit.events[0][0], "notification.suppressed")
        self.assertEqual(audit.events[0][1]["reason_code"], "resource_changed")
        self.assertNotIn("account_id", audit.events[0][1])

    def test_delivery_guard_timeout_is_bounded_and_fails_closed(self):
        self.dispatcher._guard_timeout_seconds = 0.001
        slow = lambda _context: (time.sleep(0.05) or
                                 NotificationEligibilityDecision(True, "eligible"))
        self.assertEqual(self.dispatcher._run_guard(slow, object()), (None, "guard_timeout"))
        self.assertEqual(self.dispatcher._run_guard(slow, object()), (None, "guard_timeout"))
        self.assertEqual(self.dispatcher._run_guard(slow, object()), (None, "guard_busy"))
        time.sleep(0.06)

    def test_delivery_guard_rejects_malformed_unhashable_reason_code(self):
        policy = {**POLICY, "delivery_guard": "accounting.notice.eligibility",
                  "admin_recipients": "none", "resource_type": "financial-ledger"}
        event = {"event_id": "a" * 64, "plugin_id": "demo", "account_id": "acct-a",
                 "event_type": EVENT, "service_id": "svc-a", "permission": "demo:view",
                 "payload": {"resource_id": "registry-ledger-a",
                             "notification_ref": "notice-synthetic-006"}}
        dispatcher = NotificationDispatcher(
            self.events, self.notifications, self.admin, self.mailer,
            policies={"demo": (policy,)}, active_plugins={"demo"},
            resource_registry=ActiveResourceRegistry(),
            delivery_guards={EVENT: lambda _context: NotificationEligibilityDecision(
                False, [])})
        self.assertEqual(dispatcher._check_eligibility(
            policy, event, plugin_id="demo"), (False, "guard_result_invalid"))

    def test_publisher_rejects_session_permission_and_sensitive_payload(self):
        self.authorization.allowed = False
        with self.assertRaises(PermissionError): self.publish()
        self.authorization.allowed = True
        self.context = ClientContext("acct-a", "acct-b")
        self.authorization.allowed = False
        with self.assertRaises(PermissionError): self.publish("synthetic-incident-2")
        self.authorization.allowed = True
        self.context = ClientContext("acct-a", "acct-a")
        with self.assertRaises(ValueError): self.publish("synthetic-incident-3", {"api_token": "secret"})

    def test_worker_publish_requires_worker_mode_active_account_and_owned_service(self):
        web_view = self.events.for_plugin("demo", (EVENT,), ("demo:view",), (POLICY,))
        with self.assertRaises(PermissionError):
            web_view.publish_from_worker(EVENT, account_id="acct-a", service_id="svc-a",
                                         idempotency_key="worker-event-001", permission="demo:view",
                                         payload={"resource_id": "r1"})
        worker_events = SQLitePluginEventOutbox(
            Path(self.temp.name) / "worker.sqlite3", identity=SimpleNamespace(current_identity=lambda: None),
            authorization=self.authorization, client_context=lambda: None,
            account_is_active=lambda account: account in self.active_accounts,
            service_is_active=lambda account, service, plugin: account == "acct-a" and service == "svc-a" and plugin == "demo",
            worker_mode=True)
        view = worker_events.for_plugin("demo", (EVENT,), ("demo:view",), (POLICY,))
        event_id = view.emit(EVENT, {"account_id": "acct-a", "service_id": "svc-a",
                                     "resource_id": "r1"}, "worker-event-001")
        self.assertEqual(len(worker_events.pending()), 1)
        with self.assertRaises(PermissionError):
            view.emit(EVENT, {"account_id": "acct-b", "service_id": "svc-a"}, "worker-event-002")
        self.assertTrue(event_id)

    def test_revocation_and_service_deactivation_cancel_future_delivery(self):
        self.publish()
        self.admin.allowed = False
        self.dispatcher.run_once()
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())
        self.admin.allowed = True
        self.publish("synthetic-incident-2")
        self.admin.service_active = False
        self.dispatcher.run_once()
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())

    def test_preferences_and_admin_mutes_are_applied(self):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "in_app", False)
        self.publish()
        self.dispatcher.run_once()
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "in_app", True)
        self.notifications.set_mute("admin-1", "acct-a", "demo", EVENT, "synthetic-resource", "in_app")
        self.publish("synthetic-incident-2")
        self.dispatcher.run_once()
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())

    def test_event_idempotency_and_dispatch_replay(self):
        event_id = self.publish()
        self.dispatcher.run_once()
        # Simulate a worker crash after notification insert and before event ack.
        with self.events._db() as db:
            db.execute("UPDATE plugin_event_outbox SET status='pending',next_attempt=0 WHERE event_id=?", (event_id,))
        self.dispatcher.run_once()
        self.assertEqual(len(self.notifications.list_for_user("client-a", "acct-a")), 1)

    def test_two_consumers_claim_event_atomically(self):
        event_id = self.publish()
        gate = threading.Barrier(2)
        calls = []
        def consume():
            gate.wait()
            calls.append(self.events.deliver(event_id, lambda _event: time.sleep(0.05)))
        threads = [threading.Thread(target=consume) for _ in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(3)
        self.assertEqual(sorted(calls), [False, True])

    def test_no_recipients_and_inactive_plugin_are_not_delivered(self):
        self.admin.allowed = False
        self.publish()
        self.dispatcher.run_once()
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a"), ())
        with self.events._db() as db:
            self.assertEqual(db.execute("SELECT status FROM plugin_event_outbox").fetchone()[0], "delivered")
        self.admin.allowed = True
        self.publish("synthetic-incident-2")
        self.dispatcher.active_plugins = frozenset()
        self.dispatcher.run_once()
        with self.events._db() as db:
            self.assertEqual(db.execute("SELECT status FROM plugin_event_outbox WHERE idempotency_key='synthetic-incident-2'").fetchone()[0], "failed")

    def test_email_is_off_by_default_then_explicitly_queued_and_accepted(self):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.publish()
        self.dispatcher.run_once()
        with self.events._db() as db:
            state = db.execute("SELECT state FROM core_notification_deliveries").fetchone()[0]
        self.assertEqual(state, "disabled")
        self.assertEqual(self.mailer.calls, [])
        self.notifications.set_email_enabled("admin-1", True)
        result = self.dispatcher.run_once()
        self.assertEqual(result.deliveries_attempted, 1)
        self.assertEqual(len(self.mailer.calls), 1)
        with self.events._db() as db:
            state = db.execute("SELECT state FROM core_notification_deliveries").fetchone()[0]
        self.assertEqual(state, "accepted")

    def test_email_permission_revocation_and_mute_cancel_queued_delivery(self):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        self.publish()
        self.dispatcher.process_pending_events()
        self.admin.allowed = False
        self.dispatcher._deliver_due(delivery_limit=20, now=time.time() + 5)
        self.assertEqual(len(self.mailer.calls), 0)
        with self.events._db() as db:
            self.assertEqual(db.execute("SELECT state FROM core_notification_deliveries").fetchone()[0], "cancelled")
        self.admin.allowed = True
        self.publish("synthetic-incident-2")
        self.dispatcher.process_pending_events()
        self.notifications.set_mute("admin-1", "acct-a", "demo", EVENT, "synthetic-resource", "email")
        self.dispatcher._deliver_due(delivery_limit=20, now=time.time() + 5)
        self.assertEqual(len(self.mailer.calls), 0)

    def test_temporary_retry_permanent_failure_uncertain_and_recovery(self):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        self.mailer = FakeMailer([SimpleNamespace(state="temporary", error_code="smtp_temporary")])
        self.dispatcher.mailer = self.mailer
        self.publish()
        self.dispatcher.run_once(now=time.time() + 5)
        with self.events._db() as db:
            row = db.execute("SELECT state,attempts FROM core_notification_deliveries").fetchone()
            db.execute("UPDATE core_notification_deliveries SET next_attempt=0")
        self.assertEqual((row["state"], row["attempts"]), ("queued", 1))
        self.mailer.results = [SimpleNamespace(state="uncertain", error_code="smtp_result_uncertain")]
        self.dispatcher.run_once(now=time.time() + 1)
        with self.events._db() as db:
            row = db.execute("SELECT state FROM core_notification_deliveries").fetchone()
            db.execute("UPDATE core_notification_deliveries SET state='sending'")
        self.assertEqual(row["state"], "uncertain")
        self.assertEqual(self.events.recover_notification_deliveries(), 1)
        with self.events._db() as db:
            self.assertEqual(db.execute("SELECT state FROM core_notification_deliveries").fetchone()[0], "uncertain")

    def test_permanent_smtp_failure_is_terminal(self):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        self.mailer = FakeMailer([SimpleNamespace(state="permanent", error_code="smtp_rejected")])
        self.dispatcher.mailer = self.mailer
        self.publish()
        self.dispatcher.run_once(now=time.time() + 5)
        with self.events._db() as db:
            row = db.execute("SELECT state,attempts,last_error FROM core_notification_deliveries").fetchone()
        self.assertEqual(tuple(row), ("failed", 1, "smtp_rejected"))

    def test_domain_watcher_event_ids_match_emitted_contract(self):
        names = ("domain_watcher.incident.opened", "domain_watcher.incident.recovered",
                 "domain_watcher.monitor.unknown", "domain_watcher.monitor.restored")
        policies = [{**POLICY, "event": name,
                     "title": {"pt": name, "en": name}} for name in names]
        parsed = manifest(name="domain-watcher", entrypoint="domain_watcher.plugin:create_plugin",
                          services=["domain-watcher.domains"], events=list(names),
                          permissions=["domain-watcher:view"],
                          notification_events=[{**item, "permission": "domain-watcher:view",
                                                "service_key": "domain-watcher.domains"}
                                               for item in policies])
        self.assertEqual(set(parsed.events), set(names))

    def test_worker_heartbeat_is_exposed_as_sanitized_admin_status(self):
        self.assertEqual(self.notifications.admin_status()["worker_state"], "unknown")
        timestamp = self.notifications.record_worker_heartbeat("ok")
        status = self.notifications.admin_status()
        self.assertEqual(status["worker_state"], "ok")
        self.assertEqual(status["worker_last_seen"], timestamp)
        self.assertTrue(status["worker_last_seen_utc"].endswith(" UTC"))
        self.notifications.record_worker_heartbeat("unexpected-private-value")
        self.assertEqual(self.notifications.admin_status()["worker_state"], "error")


class SMTPNotificationTests(unittest.TestCase):
    class SMTP:
        def __init__(self, *args, **kwargs):
            self.args, self.kwargs, self.message_id = args, kwargs, None
        def ehlo(self): pass
        def login(self, _user, _password): pass
        def send_message(self, message, **_kwargs):
            self.message_id = message["Message-ID"]
            return {}
        def quit(self): pass
        close = quit

    def test_simulated_smtp_uses_secure_factory_and_stable_message_id(self):
        clients = []
        def factory(*args, **kwargs):
            client = self.SMTP(*args, **kwargs)
            clients.append(client)
            return client
        mailer = CoreTransactionalMailer("synthetic-secret", smtp_factory=factory)
        result = mailer.send_notification(recipient="synthetic@example.test",
            title="Synthetic alert", summary="Resource: synthetic", notification_id="a" * 32)
        self.assertEqual(result.state, "accepted")
        self.assertEqual(clients[0].message_id, f"<atlas-notify-{'a' * 32}@core.47flare.com>")
        self.assertTrue(clients[0].kwargs["context"].check_hostname)

    def test_injection_and_invalid_message_id_are_rejected(self):
        mailer = CoreTransactionalMailer("synthetic-secret", smtp_factory=self.SMTP)
        self.assertEqual(mailer.send_notification(recipient="bad\n@example.test", title="x",
            summary="", notification_id="a" * 32).state, "permanent")


if __name__ == "__main__":
    unittest.main()
