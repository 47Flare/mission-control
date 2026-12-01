import tempfile
import sqlite3
from contextlib import contextmanager
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from domain_watcher.contracts import Domain, Monitor, ProbeResult
from domain_watcher.monitoring import MonitorEngine
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore, StorageUnavailable
from domain_watcher.worker import DomainWatcherWorker
from domain_watcher_fakes import Clock, Controls, DNS, Events, Transport


class SQLiteStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.path = Path(self.root.name) / "domain-watcher.sqlite"

    def tearDown(self):
        self.root.cleanup()

    def populated(self, store):
        now = datetime.now(timezone.utc)
        store.save_domain(Domain("d1", "example.test", "acct1", False, True, now, now))
        store.save_monitor(Monitor("m1", "d1", "https://example.test/"))
        store.set_state("challenge:example.test", {"account_id": "acct1", "token_hash": "hash",
            "expires_at": now.isoformat(), "used": False})
        store.set_state("incident:m1", {"state": "OFFLINE", "incident_id": "incident-1"})
        store.set_state("preferences:m1", {"enabled": True})
        store.set_state("maintenance:m1", {"starts_at": now.isoformat(), "ends_at": now.isoformat()})
        store.set_state("hosting-relation:d1", {"status": "active", "relation_id": "rel-1"})
        store.append_result(ProbeResult("m1", now, "OFFLINE", 500, 15, "http_error"))
        store.enqueue_event("domain_watcher.incident.opened", {"incident_id": "incident-1"},
                            "incident-1:opened")

    def test_migration_is_atomic_and_reopen_recovers_operational_data(self):
        store = SQLiteDomainWatcherStore(self.path)
        self.populated(store)
        reopened = SQLiteDomainWatcherStore(self.path)
        self.assertEqual(reopened.get_domain("d1").account_id, "acct1")
        self.assertEqual(reopened.get_monitor("m1").url, "https://example.test/")
        self.assertEqual(reopened.results("m1")[0].status_code, 500)
        self.assertEqual(reopened.get_state("incident:m1")["incident_id"], "incident-1")
        self.assertTrue(reopened.get_state("preferences:m1")["enabled"])
        self.assertEqual(reopened.get_state("hosting-relation:d1")["relation_id"], "rel-1")
        self.assertEqual(reopened.pending_events()[0]["idempotency_key"], "incident-1:opened")
        self.assertEqual(reopened.integrity_check(), "ok")

    def test_official_plugin_storage_handle_is_the_only_database_backend(self):
        class ScopedStorage:
            def __init__(self, path): self.path = path
            def connect(self):
                db = sqlite3.connect(self.path, isolation_level=None)
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
                return db
            @contextmanager
            def transaction(self, mode="IMMEDIATE"):
                db = self.connect()
                try:
                    db.execute("BEGIN " + mode)
                    yield db
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
                finally:
                    db.close()
            def migrate(self, migrations):
                db = self.connect()
                try:
                    db.execute("BEGIN EXCLUSIVE")
                    current = db.execute("PRAGMA user_version").fetchone()[0]
                    for version in range(current + 1, max(migrations) + 1):
                        migrations[version](db)
                        db.execute(f"PRAGMA user_version={version}")
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
                finally:
                    db.close()

        handle = ScopedStorage(self.path)
        store = SQLiteDomainWatcherStore(storage=handle)
        self.populated(store)
        reopened = SQLiteDomainWatcherStore(storage=handle)
        self.assertEqual(reopened.get_domain("d1").name, "example.test")
        self.assertEqual(reopened.pending_events()[0]["event_type"],
                         "domain_watcher.incident.opened")
        self.assertIsNone(reopened.path)

    def test_results_incident_and_outbox_commit_together(self):
        store = SQLiteDomainWatcherStore(self.path)
        self.populated(store)
        store.enqueue_event("fault", {}, "rolled-back")
        with self.assertRaises(RuntimeError):
            with store.transaction():
                store.append_result(ProbeResult("m1", datetime.now(timezone.utc), "ONLINE"))
                store.set_state("incident:m1", {"state": "ONLINE"})
                store.enqueue_event("recovered", {}, "rolled-back")
                raise RuntimeError("rollback")
        self.assertEqual(len(store.results("m1")), 1)
        self.assertEqual(store.get_state("incident:m1")["state"], "OFFLINE")
        self.assertEqual(len([e for e in store.pending_events() if e["idempotency_key"] == "rolled-back"]), 1)

    def test_worker_lease_allows_only_one_concurrent_owner(self):
        first, second = SQLiteDomainWatcherStore(self.path), SQLiteDomainWatcherStore(self.path)
        now = datetime.now(timezone.utc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            values = list(pool.map(lambda pair: pair[0].acquire_worker_lease(
                "probe", pair[1], now, 60), [(first, "a"), (second, "b")]))
        self.assertEqual(sum(values), 1)

    def test_worker_runs_one_cycle_and_releases_lease(self):
        store = SQLiteDomainWatcherStore(self.path)

        class Engine:
            def __init__(self): self.calls = 0
            def run_once(self): self.calls += 1

        engine = Engine()
        worker = DomainWatcherWorker(engine, store)
        self.assertTrue(worker.run_cycle())
        self.assertEqual(engine.calls, 1)
        self.assertEqual(worker.health_check()["status"], "healthy")
        self.assertTrue(store.acquire_worker_lease("domain-watcher.probe", "other",
                          datetime.now(timezone.utc), 180))
        store.release_worker_lease("domain-watcher.probe", "other")

    def test_incident_and_outbox_survive_restart_and_retry_delivery(self):
        clock, store = Clock(), SQLiteDomainWatcherStore(self.path)
        now = clock.now()
        store.save_domain(Domain("d1", "example.test", "acct1", False, True, now, now))
        store.save_monitor(Monitor("m1", "d1", "https://site.example/"))
        store.set_state("incident:m1", {"state": "ONLINE", "failures": 1, "successes": 0,
            "incident_id": None, "transitions": [], "pending_events": []})
        down = MonitorEngine(store, DNS(), Transport([(500, {}, 1)]), Controls(), None, clock)
        down.run_once()
        reopened = SQLiteDomainWatcherStore(self.path)
        class Sink(Events):
            def emit(self, event_type, payload, idempotency_key):
                raise RuntimeError("downstream unavailable")
        engine = MonitorEngine(reopened, DNS(), Transport([(500, {}, 1)]), Controls(), Sink(), clock)
        engine.run_once()
        self.assertEqual(reopened.get_state("incident:m1")["state"], "OFFLINE")
        self.assertEqual(reopened.pending_events()[0]["event_type"], "domain_watcher.incident.opened")
        class GoodSink(Events): pass
        engine.events = GoodSink()
        engine.run_once()
        self.assertEqual(reopened.pending_events(), ())
        self.assertEqual(engine.events.rows[0][0], "domain_watcher.incident.opened")

    def test_incident_lifecycle_and_idempotent_outbox_survive_reopen(self):
        clock, store = Clock(), SQLiteDomainWatcherStore(self.path)
        now = clock.now()
        store.save_domain(Domain("d1", "example.test", "acct1", False, True, now, now))
        store.save_monitor(Monitor("m1", "d1", "https://site.example/"))
        engine = MonitorEngine(store, DNS(), Transport([(500, {}, 1), (500, {}, 1)]),
                               Controls(), None, clock)
        engine.run_once(); engine.run_once()
        active = store.get_state("incident:m1")
        incident_id = active["incident_id"]
        reopened = SQLiteDomainWatcherStore(self.path)
        self.assertEqual(reopened.get_state("incident:m1")["incident_id"], incident_id)
        self.assertEqual([event["idempotency_key"] for event in reopened.pending_events()],
                         [incident_id + ":opened"])

        clock.value += timedelta(seconds=90)
        recover = MonitorEngine(reopened, DNS(), Transport([(200, {}, 1), (200, {}, 1)]),
                                 Controls(), None, clock)
        recover.run_once(); recover.run_once()
        recovered = reopened.get_state("incident:m1")
        self.assertIsNone(recovered["incident_id"])
        self.assertEqual(recovered["last_incident"]["incident_id"], incident_id)
        self.assertEqual(recovered["last_incident"]["duration_seconds"], 90)
        self.assertEqual([event["idempotency_key"] for event in reopened.pending_events()],
                         [incident_id + ":opened", incident_id + ":recovered"])
        twice = MonitorEngine(reopened, DNS(), Transport([(200, {}, 1)]),
                              Controls(), None, clock)
        twice.run_once()
        self.assertEqual(len(reopened.pending_events()), 2)

    def test_timeout_results_persist_and_drive_incident_recovery(self):
        clock, store = Clock(), SQLiteDomainWatcherStore(self.path)
        now = clock.now()
        store.save_domain(Domain("d1", "example.test", "acct1", False, True, now, now))
        store.save_monitor(Monitor("m1", "d1", "https://site.example/", timeout_seconds=2))
        engine = MonitorEngine(store, DNS(), Transport([
            (200, {}, 1), TimeoutError(), TimeoutError(),
            (200, {}, 1), (200, {}, 1)]), Controls(), None, clock)

        sequence = [engine.run_once()[0] for _ in range(3)]
        self.assertEqual([row.state for row in sequence], ["ONLINE", "OFFLINE", "OFFLINE"])
        self.assertEqual([row.error for row in sequence], [None, "timeout", "timeout"])
        self.assertEqual([row.error for row in store.results("m1")], [None, "timeout", "timeout"])
        incident = store.get_state("incident:m1")
        incident_id = incident["incident_id"]
        opened_key = incident_id + ":opened"
        self.assertEqual([row["idempotency_key"] for row in store.pending_events()], [opened_key])

        reopened = SQLiteDomainWatcherStore(self.path)
        recover = MonitorEngine(reopened, DNS(), Transport([(200, {}, 1), (200, {}, 1)]),
                                Controls(), None, clock)
        recovered = [recover.run_once()[0] for _ in range(2)]
        self.assertEqual([row.state for row in recovered], ["ONLINE", "ONLINE"])
        self.assertEqual(reopened.get_state("incident:m1")["state"], "ONLINE")
        pending = reopened.pending_events()
        self.assertEqual([row["idempotency_key"] for row in pending],
                         [opened_key, incident_id + ":recovered"])
        self.assertEqual(len({row["idempotency_key"] for row in pending}), 2)

    def test_missing_parent_fails_closed_without_creating_database(self):
        missing = Path(self.root.name) / "missing" / "db.sqlite"
        with self.assertRaises(ValueError):
            SQLiteDomainWatcherStore(missing)
        self.assertFalse(missing.parent.exists())

    def test_storage_failure_stops_cycle_without_reporting_fake_result(self):
        store = SQLiteDomainWatcherStore(self.path)
        now = datetime.now(timezone.utc)
        store.save_domain(Domain("d1", "example.test", "acct1", False, True, now, now))
        store.save_monitor(Monitor("m1", "d1", "https://site.example/"))

        class UnavailableStore:
            def __getattr__(self, name):
                return getattr(store, name)
            def append_result(self, _result):
                raise StorageUnavailable("simulated storage outage")

        events = Events()
        engine = MonitorEngine(UnavailableStore(), DNS(), Transport([(500, {}, 1)]),
                               Controls(), events, Clock())
        with self.assertRaises(StorageUnavailable):
            engine.run_once()
        self.assertEqual(store.results("m1"), ())
        self.assertIsNone(store.get_state("incident:m1"))
        self.assertEqual(events.rows, [])


if __name__ == "__main__":
    unittest.main()
