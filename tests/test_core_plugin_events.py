import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.plugin_events import SQLitePluginEventOutbox
import core.plugin_events as plugin_events_module


class IdentityPort:
    identity = Identity("synthetic-user", "acct-a", "client")
    def current_identity(self): return self.identity


class AuthorizationPort:
    allowed = True
    def authorize(self, _request): return AuthorizationDecision(self.allowed)


class PluginEventTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.identity = IdentityPort()
        self.authorization = AuthorizationPort()
        self.context = ClientContext("acct-a", "acct-a")
        self.active = {"acct-a", "acct-b"}
        self.store = SQLitePluginEventOutbox(
            Path(self.temp.name) / "events.sqlite3", identity=self.identity,
            authorization=self.authorization, client_context=lambda: self.context,
            account_is_active=lambda account: account in self.active)
        self.view = self.store.for_plugin("domainer", ("domain_watcher.incident.opened",),
                                          ("domains:monitor",))

    def tearDown(self): self.temp.cleanup()

    def publish(self, key="incident-0001", payload=None):
        return self.view.publish("domain_watcher.incident.opened", idempotency_key=key,
                                 permission="domains:monitor", payload=payload or {"resource_id":"synthetic-domain"})

    def test_authenticated_authorized_publish_is_durable_and_idempotent(self):
        event_id = self.publish()
        self.assertEqual(self.publish(), event_id)
        self.assertEqual(len(self.store.pending()), 1)
        self.assertTrue(self.store.deliver(event_id, lambda event: self.assertEqual(event["account_id"], "acct-a")))
        self.assertEqual(self.store.pending(), ())

    def test_revocation_wrong_account_inactive_and_unknown_event_denied(self):
        self.authorization.allowed = False
        with self.assertRaises(PermissionError): self.publish()
        self.authorization.allowed = True
        self.context = ClientContext("acct-a", "acct-b")
        self.authorization.allowed = False
        with self.assertRaises(PermissionError): self.publish("incident-0002")
        self.authorization.allowed = True
        self.active.remove("acct-b")
        with self.assertRaises(PermissionError): self.publish("incident-0003")
        with self.assertRaises(PermissionError):
            self.view.publish("domain_watcher.incident.closed", idempotency_key="incident-0004",
                              permission="domains:monitor", payload={})

    def test_sensitive_values_are_rejected_and_conflicting_key_fails(self):
        with self.assertRaises(ValueError): self.publish(payload={"smtp_password":"no"})
        with self.assertRaises(ValueError): self.publish(payload={"meta":{"access_token":"no"}})
        self.publish(payload={"status":"open"})
        with self.assertRaises(ValueError): self.publish(payload={"status":"closed"})

    def test_delivery_retries_with_backoff_and_recovers_interruption(self):
        event_id = self.publish()
        self.assertFalse(self.store.deliver(event_id, lambda _event: (_ for _ in ()).throw(RuntimeError())))
        self.assertEqual(self.store.pending(), ())
        with self.store._db() as db:
            db.execute("UPDATE plugin_event_outbox SET next_attempt=0 WHERE event_id=?", (event_id,))
        self.assertTrue(self.store.deliver(event_id, lambda _event: None))
        self.assertEqual(self.store.pending(), ())

    def test_interrupted_delivery_returns_to_pending(self):
        event_id = self.publish()
        with self.store._db() as db:
            db.execute("UPDATE plugin_event_outbox SET status='delivering' WHERE event_id=?", (event_id,))
        self.store.recover_interrupted()
        self.assertEqual(self.store.pending()[0]["event_id"], event_id)

    def test_notification_events_are_rate_limited_atomically_but_idempotent_retry_is_free(self):
        view = self.store.for_plugin(
            "domainer", ("domain_watcher.incident.opened",), ("domains:monitor",),
            notification_events=({"event": "domain_watcher.incident.opened",
                                  "permission": "domains:monitor",
                                  "body_fields": (), "required_body_fields": ()},))
        old_limit = plugin_events_module.NOTIFICATION_EVENT_RATE_LIMIT
        try:
            plugin_events_module.NOTIFICATION_EVENT_RATE_LIMIT = 2
            publish = lambda key: view.publish(
                "domain_watcher.incident.opened", idempotency_key=key,
                permission="domains:monitor", payload={"resource_id": "synthetic"})
            first = publish("rate-limit-0001")
            self.assertEqual(publish("rate-limit-0001"), first)
            publish("rate-limit-0002")
            with self.assertRaisesRegex(PermissionError, "event_notification_rate_limited"):
                publish("rate-limit-0003")
            self.assertEqual(len(self.store.pending()), 2)
        finally:
            plugin_events_module.NOTIFICATION_EVENT_RATE_LIMIT = old_limit

    def test_worker_resolves_declared_service_key_and_is_idempotent(self):
        class WorkerIdentity:
            def current_identity(self): return None

        resolved = []
        active_services = {("acct-a", "service-a", "domainer")}
        worker_store = SQLitePluginEventOutbox(
            Path(self.temp.name) / "worker-events.sqlite3",
            identity=WorkerIdentity(), account_is_active=lambda account: account in self.active,
            service_is_active=lambda account, service, plugin: (
                (account, service, plugin) in active_services),
            resolve_service_id=lambda account, key, plugin: (
                resolved.append((account, key, plugin)) or
                ("service-a" if (account, key, plugin) ==
                 ("acct-a", "domainer.domains", "domainer") else None)),
            worker_mode=True)
        view = worker_store.for_plugin(
            "domainer", ("domain_watcher.incident.opened",), ("domains:monitor",),
            notification_events=({"event": "domain_watcher.incident.opened",
                                  "permission": "domains:monitor",
                                  "service_key": "domainer.domains"},))
        payload = {"account_id": "acct-a", "service_id": None,
                   "resource_id": "synthetic-domain"}
        event_id = view.emit("domain_watcher.incident.opened", payload, "incident-0001")
        self.assertEqual(view.emit("domain_watcher.incident.opened", payload,
                                   "incident-0001"), event_id)
        self.assertEqual(resolved, [("acct-a", "domainer.domains", "domainer")] * 2)
        self.assertEqual(len(worker_store.pending()), 1)
        active_services.add(("acct-a", "other-service", "domainer"))
        with self.assertRaisesRegex(PermissionError, "event_service_context_required"):
            view.emit("domain_watcher.incident.opened",
                      {**payload, "service_id": "other-service"}, "incident-0002")
        self.assertEqual(len(worker_store.pending()), 1)

    def test_worker_service_resolution_fails_closed_for_missing_or_ambiguous_service(self):
        class WorkerIdentity:
            def current_identity(self): return None

        for resolved_id in (None, ""):
            worker_store = SQLitePluginEventOutbox(
                Path(self.temp.name) / f"worker-{resolved_id!r}.sqlite3",
                identity=WorkerIdentity(), account_is_active=lambda _account: True,
                service_is_active=lambda *_args: True,
                resolve_service_id=lambda *_args, value=resolved_id: value,
                worker_mode=True)
            view = worker_store.for_plugin(
                "domainer", ("domain_watcher.incident.opened",), ("domains:monitor",),
                notification_events=({"event": "domain_watcher.incident.opened",
                                      "permission": "domains:monitor",
                                      "service_key": "domainer.domains"},))
            with self.assertRaisesRegex(PermissionError, "event_service_context_required"):
                view.emit("domain_watcher.incident.opened",
                          {"account_id": "acct-a", "resource_id": "synthetic-domain"},
                          "incident-0002")
            self.assertEqual(worker_store.pending(), ())


if __name__ == "__main__": unittest.main()
