import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.contracts import AuthorizationDecision, ClientContext, Identity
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
    def notification_recipients(self, account, permission):
        if account != "acct-a" or permission != "demo:view" or not self.allowed:
            return ()
        return tuple(self.recipients)
    def notification_service_active(self, account, plugin, service):
        return self.service_active and (account, plugin, service) == (
            "acct-a", "demo", "demo.inventory")
    def account_email_language_for_user(self, _user_id, account_id=None):
        scoped = getattr(self, "email_languages", {})
        return scoped.get(account_id, getattr(self, "email_language", None))


class FakeMailer:
    def __init__(self, results=None):
        self.results = list(results or [SimpleNamespace(state="accepted")])
        self.calls = []
    def send_notification(self, **kwargs):
        self.calls.append(kwargs)
        return self.results.pop(0) if self.results else SimpleNamespace(state="accepted")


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
        typed = {**POLICY, "body_field_types": {"resource_id": "string", "status_code": "integer"}}
        self.assertEqual(manifest(notification_events=[typed]).notification_events[0]["body_field_types"],
                         typed["body_field_types"])
        required = {**typed, "required_body_fields": ["resource_id"]}
        self.assertEqual(manifest(notification_events=[required]).notification_events[0]["required_body_fields"],
                         ("resource_id",))
        with self.assertRaises(PluginManifestError):
            manifest(notification_events=[{**required, "required_body_fields": ["email"]}])
        with self.assertRaises(PluginManifestError):
            manifest(notification_events=[{**typed, "body_field_types": {"status_code": "string"}}])

    def test_authorized_event_generates_account_scoped_in_app_notification(self):
        self.publish()
        result = self.dispatcher.run_once()
        self.assertEqual(result.events_processed, 1)
        rows = self.notifications.list_for_user("client-a", "acct-a")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "warning")
        self.assertEqual(rows[0]["summary"], "Recurso: synthetic-resource\nC\u00f3digo de estado: 503")
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-b"), ())

    def test_typed_notification_fields_reject_wrong_runtime_types(self):
        typed_policy = {**POLICY, "body_field_types": {
            "resource_id": "string", "status_code": "integer"}}
        self.dispatcher.policies[EVENT] = ("demo", typed_policy)
        self.publish(payload={"resource_id": "synthetic-resource", "status_code": "503"})
        self.dispatcher.run_once()
        self.assertEqual(self.notifications.list_for_user("client-a", "acct-a")[0]["summary"],
                         "Recurso: synthetic-resource")

    def test_required_template_variables_are_validated_at_event_publication(self):
        policy = {**POLICY, "required_body_fields": ["resource_id"]}
        view = self.events.for_plugin("demo", (EVENT,), ("demo:view",), (policy,))
        with self.assertRaisesRegex(ValueError, "event_notification_payload_invalid"):
            view.publish(EVENT, idempotency_key="required-field-missing", permission="demo:view",
                         payload={"status_code": 503})
        event_id = view.publish(EVENT, idempotency_key="required-field-present", permission="demo:view",
                                payload={"resource_id": "synthetic-resource", "status_code": 503})
        self.assertTrue(event_id)

    def test_account_email_locale_is_used_when_global_preference_is_absent(self):
        self.admin.email_language = "en"
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        self.publish()
        self.dispatcher.run_once(now=time.time() + 5)
        self.assertEqual(self.mailer.calls[0]["title"], "Incident")
        with self.events._db() as db:
            self.assertEqual(db.execute("SELECT email_language FROM core_notifications").fetchone()[0], "en")

    def test_auto_global_language_does_not_override_account_email_locale(self):
        self.admin.email_language = "en"
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        with self.events._db() as db:
            db.execute("CREATE TABLE core_user_preferences(subject_id TEXT PRIMARY KEY, language TEXT NOT NULL, theme TEXT NOT NULL, resolved_language TEXT NOT NULL, updated_at REAL NOT NULL)")
            db.execute("INSERT INTO core_user_preferences VALUES('client-a','auto','system','pt-PT',?)", (time.time(),))
        self.publish()
        self.dispatcher.run_once(now=time.time() + 5)
        self.assertEqual(self.mailer.calls[0]["title"], "Incident")
        with self.events._db() as db:
            self.assertEqual(db.execute("SELECT email_language FROM core_notifications").fetchone()[0], "en")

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

    def test_email_uses_recipient_global_locale_and_core_escaped_html_template(self):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        with self.events._db() as db:
            db.execute("CREATE TABLE core_user_preferences(subject_id TEXT PRIMARY KEY, language TEXT NOT NULL, theme TEXT NOT NULL, resolved_language TEXT NOT NULL, updated_at REAL NOT NULL)")
            db.execute("INSERT INTO core_user_preferences VALUES('client-a','en','system','en',?)", (time.time(),))
        self.publish(payload={"resource_id": "<img src=x>", "status_code": 503})
        self.dispatcher.run_once(now=time.time() + 5)
        self.assertEqual(self.mailer.calls[0]["title"], "Incident")
        self.assertIn("&lt;img src=x&gt;", self.mailer.calls[0]["html_body"])
        self.assertNotIn("<img src=x>", self.mailer.calls[0]["html_body"])
        with self.events._db() as db:
            row = db.execute("SELECT email_title,email_summary,email_language,template_version FROM core_notifications").fetchone()
        self.assertEqual(row["email_title"], "Incident")
        self.assertEqual(row["email_language"], "en")
        self.assertEqual(row["template_version"], "core.notification.generic.v1")

    def test_email_uses_event_account_language_when_global_preference_is_auto(self):
        self.notifications.set_preference("client-a", "acct-a", "demo", EVENT, "email", True)
        self.notifications.set_email_enabled("admin-1", True)
        self.admin.email_languages = {"acct-a": "en", "acct-b": "pt"}
        with self.events._db() as db:
            db.execute("CREATE TABLE core_user_preferences(subject_id TEXT PRIMARY KEY, language TEXT NOT NULL, theme TEXT NOT NULL, resolved_language TEXT NOT NULL, updated_at REAL NOT NULL)")
            db.execute("INSERT INTO core_user_preferences VALUES('client-a','auto','system','en',?)", (time.time(),))
        self.publish()
        self.dispatcher.run_once(now=time.time() + 5)
        self.assertEqual(self.mailer.calls[0]["title"], "Incident")
        with self.events._db() as db:
            row = db.execute("SELECT email_language FROM core_notifications").fetchone()
        self.assertEqual(row["email_language"], "en")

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
