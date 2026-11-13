from __future__ import annotations

import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from core.administration import AdministrationStore
from core.events import CoreEventError, CoreEventStore
from core.local_auth import LocalAuthStore


class CoreEventTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-event-lab-")
        self.db_path = Path(self.temp.name) / "core.sqlite3"
        auth = LocalAuthStore(self.db_path, rate_limit_key=b"core-event-lab-rate-key-32-bytes!")
        auth.initialize_schema()
        self.admin = AdministrationStore(self.db_path)
        self.admin.initialize_schema()
        self.actor = auth.bootstrap_admin("events@example.test", "Synthetic-Events-Passphrase-2030!")
        self.admin.synchronize_local_admins()
        self.events = CoreEventStore(self.db_path)

    def tearDown(self):
        self.temp.cleanup()

    def _event_count(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            return db.execute("SELECT COUNT(*) FROM core_event_outbox").fetchone()[0]

    def test_schema_v9_is_additive_and_idempotent(self):
        self.admin.initialize_schema()
        self.admin.initialize_schema()
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_admin_schema").fetchone()[0], 9)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            names = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"core_event_outbox", "core_event_subscriptions",
                             "core_event_deliveries",
                             "core_event_subscription_audit"}.issubset(names))

    def test_v7_to_v9_migration_is_atomic_and_repeatable(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("DROP TABLE core_event_deliveries")
            db.execute("DROP TABLE core_event_subscriptions")
            db.execute("DROP TABLE core_event_outbox")
            db.execute("DROP TRIGGER core_admin_audit_to_event_outbox")
            db.execute("UPDATE core_admin_schema SET version=7")
            db.commit()
        with patch("core.administration.initialize_event_tables",
                   side_effect=RuntimeError("synthetic migration failure")):
            with self.assertRaisesRegex(RuntimeError, "synthetic migration failure"):
                self.admin.initialize_schema()
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_admin_schema").fetchone()[0], 7)
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='core_event_outbox'").fetchone())
        self.admin.initialize_schema()
        self.admin.initialize_schema()
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_admin_schema").fetchone()[0], 9)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_v8_to_v9_adds_subscription_audit_without_losing_event_rows(self):
        event_id = self.events.publish("core.test.preserved", subject_ref="subject-1",
                                       idempotency_key="v8-preservation")
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("DROP TABLE core_event_subscription_audit")
            db.execute("UPDATE core_admin_schema SET version=8")
            db.commit()
        self.admin.initialize_schema()
        self.admin.initialize_schema()
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT version FROM core_admin_schema").fetchone()[0], 9)
            self.assertEqual(db.execute("SELECT event_id FROM core_event_outbox").fetchone()[0],
                             event_id)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_domain_mutation_and_event_commit_atomically(self):
        before = self._event_count()
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("CREATE TRIGGER fail_event_insert BEFORE INSERT ON core_event_outbox "
                       "BEGIN SELECT RAISE(ABORT,'synthetic event failure'); END")
            db.commit()
        with self.assertRaisesRegex(ValueError, "conflict_or_reference_invalid"):
            self.admin.mutate(self.actor, "account_create", {"name": "Atomic test"})
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_accounts").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_admin_audit").fetchone()[0], 0)
        self.assertEqual(self._event_count(), before)
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("DROP TRIGGER fail_event_insert")
            db.commit()

        account_id = self.admin.mutate(self.actor, "account_create", {"name": "Committed"})
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute("SELECT event_type,account_id FROM core_event_outbox").fetchone()
        self.assertEqual(row, ("core.account.created", account_id))

    def test_publish_is_idempotent_and_rejects_conflicting_payload(self):
        first = self.events.publish("core.test.created", subject_ref="subject-1",
                                    idempotency_key="same-operation", payload={"kind": "demo"})
        second = self.events.publish("core.test.created", subject_ref="subject-1",
                                     idempotency_key="same-operation", payload={"kind": "demo"})
        self.assertEqual(first, second)
        self.assertEqual(self._event_count(), 1)
        with self.assertRaisesRegex(CoreEventError, "idempotency conflict"):
            self.events.publish("core.test.created", subject_ref="subject-1",
                                idempotency_key="same-operation", payload={"kind": "changed"})

    def test_concurrent_publish_with_same_key_creates_one_event(self):
        def publish(_index):
            return self.events.publish("core.test.created", subject_ref="subject-1",
                idempotency_key="concurrent-same-key", payload={"kind": "demo"})
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=6) as pool:
            event_ids = list(pool.map(publish, range(12)))
        self.assertEqual(len(set(event_ids)), 1)
        self.assertEqual(self._event_count(), 1)

    def test_payload_rejects_sensitive_nested_fields(self):
        with self.assertRaisesRegex(CoreEventError, "sensitive"):
            self.events.publish("core.test.created", subject_ref="subject-1",
                                idempotency_key="sensitive", payload={"details": {"api_token": "x"}})

    def test_plugin_publisher_pins_namespace_account_and_idempotency_producer(self):
        account_id = self.admin.mutate(self.actor, "account_create", {"name": "Publisher scope"})
        publisher = self.events.scoped_publisher("sample-plugin",
            approved_event_types={"sample-plugin.record.created"}, account_id=account_id)
        event_id = publisher.publish("sample-plugin.record.created", subject_ref="record-1",
                                     idempotency_key="record-1-created")
        with closing(sqlite3.connect(self.db_path)) as db:
            row = db.execute("SELECT producer,account_id,event_type FROM core_event_outbox "
                             "WHERE event_id=?", (event_id,)).fetchone()
        self.assertEqual(row, ("sample-plugin", account_id, "sample-plugin.record.created"))
        with self.assertRaisesRegex(CoreEventError, "not approved"):
            publisher.publish("core.account.disabled", subject_ref="account-a",
                              idempotency_key="spoof-core")
        with self.assertRaisesRegex(CoreEventError, "namespace"):
            self.events.scoped_publisher("sample-plugin",
                approved_event_types={"core.account.disabled"})

    def test_dispatch_requires_enabled_subscription_and_authorization(self):
        self.events.publish("core.test.created", subject_ref="subject-1", idempotency_key="delivery")
        self.events.subscribe("sample-plugin", "core.test.created",
                              approved_event_types={"core.test.created"})
        self.events.set_plugin_enabled("sample-plugin", False)
        calls = []
        self.assertEqual(self.events.dispatch_once("sample-plugin", calls.append,
            plugin_active=lambda _plugin: True, authorize_event=lambda _plugin, _event: True), "empty")
        self.assertEqual(calls, [])

        self.events.set_plugin_enabled("sample-plugin", True)
        self.assertEqual(self.events.dispatch_once("sample-plugin", calls.append,
            plugin_active=lambda _plugin: True, authorize_event=lambda _plugin, _event: False), "blocked")
        self.assertEqual(calls, [])
        self.assertEqual(self.events.delivery_snapshot("sample-plugin")[0]["state"], "blocked")

    def test_manifest_subscription_reconciliation_is_audited_idempotent_and_blocks_pending(self):
        self.events.publish("core.test.created", subject_ref="subject-1",
                            idempotency_key="subscription-reconcile")
        changes = self.events.reconcile_subscriptions("sample-plugin",
            desired_event_types={"core.test.created"},
            approved_event_types={"core.test.created"}, actor_ref="admin-synthetic")
        self.assertEqual(changes, (("core.test.created", "enabled"),))
        self.assertEqual(self.events.reconcile_subscriptions("sample-plugin",
            desired_event_types={"core.test.created"},
            approved_event_types={"core.test.created"}, actor_ref="admin-synthetic"), ())
        self.assertEqual(self.events.dispatch_once("sample-plugin",
            lambda _event: (_ for _ in ()).throw(RuntimeError("synthetic")),
            plugin_active=lambda _plugin: True,
            authorize_event=lambda _plugin, _event: True), "retry")

        changes = self.events.reconcile_subscriptions("sample-plugin",
            desired_event_types=(), approved_event_types={"core.test.created"},
            actor_ref="admin-synthetic")
        self.assertEqual(changes, (("core.test.created", "disabled"),))
        self.assertEqual(self.events.delivery_snapshot("sample-plugin")[0]["state"], "blocked")
        with closing(sqlite3.connect(self.db_path)) as db:
            audit = db.execute("SELECT actor_ref,event_type,action "
                "FROM core_event_subscription_audit ORDER BY id").fetchall()
        self.assertEqual(audit, [
            ("admin-synthetic", "core.test.created", "enabled"),
            ("admin-synthetic", "core.test.created", "disabled"),
        ])

        # Re-enabling is a new explicit transition and does not resurrect revoked delivery.
        self.events.reconcile_subscriptions("sample-plugin",
            desired_event_types={"core.test.created"},
            approved_event_types={"core.test.created"}, actor_ref="admin-synthetic")
        self.assertEqual(self.events.delivery_snapshot("sample-plugin")[0]["state"], "blocked")
        self.assertEqual(self.events.dispatch_once("sample-plugin", lambda _event: None,
            plugin_active=lambda _plugin: True,
            authorize_event=lambda _plugin, _event: True), "empty")

    def test_plugin_removal_revokes_subscriptions_audits_and_blocks_deliveries(self):
        self.events.publish("sample-plugin.record.created", subject_ref="record-1",
                            producer="sample-plugin", idempotency_key="remove-pending")
        self.events.reconcile_subscriptions("sample-plugin",
            desired_event_types={"sample-plugin.record.created"},
            approved_event_types={"sample-plugin.record.created"}, actor_ref="admin-1")
        self.assertEqual(self.events.dispatch_once("sample-plugin", lambda _event: None,
            plugin_active=lambda _plugin: True,
            authorize_event=lambda _plugin, _event: True), "delivered")
        self.events.publish("sample-plugin.record.created", subject_ref="record-2",
                            producer="sample-plugin", idempotency_key="remove-pending-2")
        self.assertEqual(self.events.dispatch_once("sample-plugin",
            lambda _event: (_ for _ in ()).throw(RuntimeError("temporary")),
            plugin_active=lambda _plugin: True,
            authorize_event=lambda _plugin, _event: True), "retry")

        changes = self.events.revoke_plugin_subscriptions(
            "sample-plugin", actor_ref="admin-remove")
        self.assertEqual(changes, (("sample-plugin.record.created", "disabled"),))
        self.assertEqual(self.events.revoke_plugin_subscriptions(
            "sample-plugin", actor_ref="admin-remove-replay"), ())
        self.assertEqual(self.events.subscription_snapshot()[0]["enabled"], 0)
        deliveries = {row["subject_ref"]: row
                      for row in self.events.delivery_snapshot("sample-plugin")}
        self.assertEqual(deliveries["record-2"]["state"], "blocked")
        audit = self.events.subscription_history(plugin_id="sample-plugin")
        self.assertEqual(audit[0]["actor_ref"], "admin-remove")
        self.assertEqual(audit[0]["action"], "disabled")

    def test_manifest_subscription_reconciliation_rejects_unapproved_or_invalid_values(self):
        with self.assertRaisesRegex(CoreEventError, "not host-approved"):
            self.events.reconcile_subscriptions("sample-plugin",
                desired_event_types={"core.unauthorized"},
                approved_event_types={"core.approved"}, actor_ref="admin-synthetic")
        with self.assertRaisesRegex(CoreEventError, "subscription actor"):
            self.events.reconcile_subscriptions("sample-plugin",
                desired_event_types={"core.approved"},
                approved_event_types={"core.approved"}, actor_ref="")

    def test_concurrent_subscription_reconciliation_audits_one_transition(self):
        from concurrent.futures import ThreadPoolExecutor

        def reconcile(_):
            return self.events.reconcile_subscriptions("sample-plugin",
                desired_event_types={"core.test.concurrent"},
                approved_event_types={"core.test.concurrent"},
                actor_ref="admin-synthetic")

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(reconcile, range(8)))
        self.assertEqual(sum(bool(result) for result in results), 1)
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_event_subscription_audit "
                "WHERE event_type='core.test.concurrent'").fetchone()[0], 1)

    def test_concurrent_dispatchers_do_not_run_same_handler_concurrently(self):
        self.events.publish("core.test.created", subject_ref="subject-1", idempotency_key="concurrent")
        self.events.subscribe("sample-plugin", "core.test.created",
                              approved_event_types={"core.test.created"})
        entered, release = threading.Event(), threading.Event()
        calls = []

        def handler(event):
            calls.append(event.event_id)
            entered.set()
            self.assertTrue(release.wait(5))

        outcome = []
        thread = threading.Thread(target=lambda: outcome.append(self.events.dispatch_once(
            "sample-plugin", handler, plugin_active=lambda _plugin: True,
            authorize_event=lambda _plugin, _event: True, worker_id="worker-a")))
        thread.start()
        self.assertTrue(entered.wait(5))
        second = self.events.dispatch_once("sample-plugin", handler,
            plugin_active=lambda _plugin: True,
            authorize_event=lambda _plugin, _event: True, worker_id="worker-b")
        release.set()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(second, "empty")
        self.assertEqual(outcome, ["delivered"])
        self.assertEqual(len(calls), 1)

    def test_handler_failure_is_retried_only_after_backoff_and_then_acknowledged(self):
        self.events.publish("core.test.created", subject_ref="subject-1", idempotency_key="retry")
        self.events.subscribe("sample-plugin", "core.test.created",
                              approved_event_types={"core.test.created"})
        self.assertEqual(self.events.dispatch_once("sample-plugin", lambda _event: (_ for _ in ()).throw(
            RuntimeError("synthetic")), plugin_active=lambda _plugin: True,
            authorize_event=lambda _plugin, _event: True), "retry")
        self.assertEqual(self.events.delivery_snapshot("sample-plugin")[0]["state"], "pending")
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("UPDATE core_event_deliveries SET available_at='2000-01-01T00:00:00+00:00'")
            db.commit()
        self.assertEqual(self.events.dispatch_once("sample-plugin", lambda _event: None,
            plugin_active=lambda _plugin: True, authorize_event=lambda _plugin, _event: True), "delivered")
        self.assertEqual(self.events.delivery_snapshot("sample-plugin")[0]["state"], "delivered")


if __name__ == "__main__":
    unittest.main()
