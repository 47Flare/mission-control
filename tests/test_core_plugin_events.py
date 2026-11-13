import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.plugin_events import SQLitePluginEventOutbox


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


if __name__ == "__main__": unittest.main()
