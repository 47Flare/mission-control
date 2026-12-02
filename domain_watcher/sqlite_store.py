"""Plugin-owned persistence using official Core storage or explicit DEV SQLite."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from threading import local
from typing import Mapping

from .contracts import Domain, Monitor, ProbeResult


class StorageUnavailable(RuntimeError):
    """The explicitly configured plugin database cannot be used."""


class SQLiteDomainWatcherStore:
    """Domain/monitor repositories over Core plugin_storage or isolated DEV SQLite."""

    SCHEMA_VERSION = 2
    DOMAIN_KINDS = frozenset({"customer_associated", "platform_managed",
                              "external_monitor_only", "legacy_unclassified"})

    def __init__(self, database_path: str | os.PathLike | None = None, *,
                 storage=None, timeout_seconds: float = 5.0, initialize: bool = True):
        if (storage is None) == (database_path is None):
            raise ValueError("configure exactly one of plugin storage or DEV SQLite path")
        self.storage = storage
        self.path = None
        if storage is not None:
            if not all(callable(getattr(storage, name, None))
                       for name in ("connect", "transaction", "migrate")):
                raise ValueError("Core plugin storage handle is incompatible")
        else:
            raw_path = Path(database_path).expanduser()
            if not raw_path.is_absolute():
                raise ValueError("Domain Watcher SQLite path must be absolute")
            if raw_path.exists() and raw_path.is_symlink():
                raise ValueError("Domain Watcher SQLite path cannot be a symlink")
            self.path = raw_path.resolve(strict=False)
            if not self.path.parent.is_dir():
                raise ValueError("Domain Watcher SQLite parent directory must already exist")
        if timeout_seconds <= 0 or timeout_seconds > 60:
            raise ValueError("SQLite busy timeout must be between 0 and 60 seconds")
        self.timeout_seconds = float(timeout_seconds)
        self._local = local()
        if initialize:
            self.initialize_schema()

    def _connect(self):
        try:
            connection = (self.storage.connect() if self.storage is not None else
                sqlite3.connect(str(self.path), timeout=self.timeout_seconds,
                                isolation_level=None))
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(f"PRAGMA busy_timeout={int(self.timeout_seconds * 1000)}")
            connection.execute("PRAGMA synchronous=FULL")
            return connection
        except sqlite3.Error as exc:
            raise StorageUnavailable("plugin storage unavailable") from exc

    @contextmanager
    def _connection(self):
        current = getattr(self._local, "connection", None)
        if current is not None:
            yield current
            return
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self):
        current = getattr(self._local, "connection", None)
        if current is not None:
            depth = int(getattr(self._local, "depth", 0)) + 1
            savepoint = f"domain_watcher_sp_{depth}"
            current.execute(f"SAVEPOINT {savepoint}")
            self._local.depth = depth
            try:
                yield self
                current.execute(f"RELEASE SAVEPOINT {savepoint}")
            except Exception:
                current.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                current.execute(f"RELEASE SAVEPOINT {savepoint}")
                raise
            finally:
                self._local.depth = depth - 1
            return

        self._local.depth = 0
        try:
            if self.storage is not None:
                with self.storage.transaction(mode="IMMEDIATE") as connection:
                    self._local.connection = connection
                    yield self
            else:
                connection = self._connect()
                self._local.connection = connection
                connection.execute("BEGIN IMMEDIATE")
                yield self
                connection.commit()
        except sqlite3.Error as exc:
            connection = getattr(self._local, "connection", None)
            if connection is not None:
                connection.rollback()
            raise StorageUnavailable("plugin storage transaction failed") from exc
        except Exception:
            connection = getattr(self._local, "connection", None)
            if connection is not None and self.storage is None:
                connection.rollback()
            raise
        finally:
            connection = getattr(self._local, "connection", None)
            self._local.connection = None
            self._local.depth = 0
            if connection is not None and self.storage is None:
                connection.close()

    def initialize_schema(self):
        if self.path is not None and self.path.exists() and self.path.is_symlink():
            raise ValueError("Domain Watcher SQLite path cannot be a symlink")
        if self.storage is not None:
            # Core owns migration serialization, user_version, and rollback.
            self.storage.migrate({1: self._create_schema,
                                  2: self._migrate_domain_classifications})
            return
        # journal_mode is a database property and must be set outside a write
        # transaction. All DDL and migration markers below remain atomic.
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=DELETE")
        with self.transaction():
            with self._connection() as connection:
                connection.execute("CREATE TABLE IF NOT EXISTS schema_migrations ("
                    "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
                version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                if version > self.SCHEMA_VERSION:
                    raise StorageUnavailable("plugin storage schema is newer than this adapter")
                if version < 1:
                    self._create_schema(connection)
                    connection.execute(
                        "INSERT INTO schema_migrations(version,applied_at) VALUES(1,?)",
                        (datetime.now(timezone.utc).isoformat(),))
                    connection.execute("PRAGMA user_version=1")
                    version = 1
                if version < 2:
                    self._migrate_domain_classifications(connection)
                    connection.execute(
                        "INSERT INTO schema_migrations(version,applied_at) VALUES(2,?)",
                        (datetime.now(timezone.utc).isoformat(),))
                    connection.execute("PRAGMA user_version=2")
        if self.path is not None and os.name != "nt":
            os.chmod(self.path, 0o600)

    @staticmethod
    def _create_schema(connection):
        for statement in ("""
                    CREATE TABLE domains (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL UNIQUE,
                        account_id TEXT,
                        archived INTEGER NOT NULL CHECK (archived IN (0,1)),
                        verified INTEGER NOT NULL CHECK (verified IN (0,1)),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE INDEX domains_account_active
                        ON domains(account_id, archived, name);
                    CREATE TABLE monitors (
                        id TEXT PRIMARY KEY,
                        domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE RESTRICT,
                        url TEXT NOT NULL,
                        interval_seconds INTEGER NOT NULL CHECK(interval_seconds BETWEEN 30 AND 86400),
                        timeout_seconds INTEGER NOT NULL CHECK(timeout_seconds BETWEEN 1 AND 30),
                        accepted_status_min INTEGER NOT NULL CHECK(accepted_status_min BETWEEN 100 AND 599),
                        accepted_status_max INTEGER NOT NULL CHECK(accepted_status_max BETWEEN accepted_status_min AND 599),
                        enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
                    );
                    CREATE INDEX monitors_domain ON monitors(domain_id, enabled);
                    CREATE TABLE monitor_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE RESTRICT,
                        checked_at TEXT NOT NULL,
                        state TEXT NOT NULL CHECK(state IN ('ONLINE','OFFLINE','UNKNOWN','PAUSED')),
                        status_code INTEGER,
                        latency_ms INTEGER,
                        error TEXT
                    );
                    CREATE INDEX monitor_results_history
                        ON monitor_results(monitor_id, checked_at DESC, id DESC);
                    CREATE TABLE plugin_state (
                        key TEXT PRIMARY KEY,
                        value_json TEXT NOT NULL CHECK(json_valid(value_json)),
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE event_outbox (
                        idempotency_key TEXT PRIMARY KEY,
                        event_type TEXT NOT NULL,
                        payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
                        attempts INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE worker_leases (
                        job_name TEXT PRIMARY KEY,
                        owner_id TEXT NOT NULL,
                        lease_until TEXT NOT NULL
                    );
                    """).split(";"):
            if statement.strip():
                connection.execute(statement)

    @classmethod
    def _migrate_domain_classifications(cls, connection):
        """Add classification sidecar without rewriting domain/monitor IDs."""
        connection.execute("""CREATE TABLE IF NOT EXISTS domain_classifications (
            domain_id TEXT PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
            domain_kind TEXT NOT NULL CHECK(domain_kind IN (
                'customer_associated','platform_managed','external_monitor_only',
                'legacy_unclassified')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""")
        now = datetime.now(timezone.utc).isoformat()
        connection.execute("""INSERT OR IGNORE INTO domain_classifications
            (domain_id,domain_kind,created_at,updated_at)
            SELECT id,CASE WHEN account_id IS NULL THEN 'legacy_unclassified'
                           ELSE 'customer_associated' END,?,?
            FROM domains""", (now, now))

    @staticmethod
    def _domain(row):
        if row is None:
            return None
        return Domain(row["id"], row["name"], row["account_id"], bool(row["archived"]),
                      bool(row["verified"]), datetime.fromisoformat(row["created_at"]),
                      datetime.fromisoformat(row["updated_at"]),
                      row["domain_kind"] if "domain_kind" in row.keys()
                      else "legacy_unclassified")

    @staticmethod
    def _domain_select():
        return ("SELECT d.*,COALESCE(c.domain_kind,'legacy_unclassified') AS domain_kind "
                "FROM domains d LEFT JOIN domain_classifications c ON c.domain_id=d.id")

    @staticmethod
    def _monitor(row):
        if row is None:
            return None
        return Monitor(row["id"], row["domain_id"], row["url"], row["interval_seconds"],
                       row["timeout_seconds"], row["accepted_status_min"],
                       row["accepted_status_max"], bool(row["enabled"]))

    def get_domain(self, domain_id: str) -> Domain | None:
        with self._connection() as db:
            return self._domain(db.execute(self._domain_select() + " WHERE d.id=?",
                                           (domain_id,)).fetchone())

    def find_domain(self, canonical_name: str) -> Domain | None:
        with self._connection() as db:
            return self._domain(db.execute(self._domain_select() + " WHERE d.name=?",
                                           (canonical_name,)).fetchone())

    def save_domain(self, domain: Domain) -> None:
        if domain.domain_kind not in self.DOMAIN_KINDS:
            raise ValueError("domain_kind_invalid")
        with self.transaction():
            with self._connection() as db:
                db.execute("""INSERT INTO domains
                    (id,name,account_id,archived,verified,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,account_id=excluded.account_id,archived=excluded.archived,
                    verified=excluded.verified,updated_at=excluded.updated_at""",
                    (domain.id, domain.name, domain.account_id, int(domain.archived),
                     int(domain.verified), domain.created_at.isoformat(), domain.updated_at.isoformat()))
                db.execute("""INSERT INTO domain_classifications
                    (domain_id,domain_kind,created_at,updated_at) VALUES(?,?,?,?)
                    ON CONFLICT(domain_id) DO UPDATE SET domain_kind=excluded.domain_kind,
                        updated_at=excluded.updated_at""",
                    (domain.id, domain.domain_kind, domain.created_at.isoformat(),
                     domain.updated_at.isoformat()))

    def delete_domain_if_unreferenced(self, domain_id: str) -> bool:
        """Delete only a plugin-owned domain with no monitor dependents."""
        with self.transaction():
            with self._connection() as db:
                if db.execute("SELECT 1 FROM monitors WHERE domain_id=? LIMIT 1",
                               (domain_id,)).fetchone():
                    return False
                cursor = db.execute("DELETE FROM domains WHERE id=?", (domain_id,))
                return cursor.rowcount == 1

    def list_domains(self, account_id: str | None = None):
        query, args = "SELECT * FROM domains", ()
        if account_id is not None:
            query += " WHERE d.account_id=?"
            args = (account_id,)
        query = self._domain_select() + query[len("SELECT * FROM domains"):]
        query += " ORDER BY d.name,d.id"
        with self._connection() as db:
            return tuple(self._domain(row) for row in db.execute(query, args))

    def get_monitor(self, monitor_id: str) -> Monitor | None:
        with self._connection() as db:
            return self._monitor(db.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone())

    def list_monitors(self):
        with self._connection() as db:
            return tuple(self._monitor(row) for row in
                         db.execute("SELECT * FROM monitors ORDER BY id"))

    def list_monitors_for_domain(self, domain_id: str):
        if not isinstance(domain_id, str) or not domain_id:
            raise ValueError("domain id is required")
        with self._connection() as db:
            return tuple(self._monitor(row) for row in db.execute(
                "SELECT * FROM monitors WHERE domain_id=? ORDER BY id", (domain_id,)))

    def save_monitor(self, monitor: Monitor) -> None:
        with self.transaction():
            with self._connection() as db:
                db.execute("""INSERT INTO monitors VALUES(?,?,?,?,?,?,?,?)
                    ON CONFLICT(id) DO UPDATE SET domain_id=excluded.domain_id,url=excluded.url,
                    interval_seconds=excluded.interval_seconds,timeout_seconds=excluded.timeout_seconds,
                    accepted_status_min=excluded.accepted_status_min,
                    accepted_status_max=excluded.accepted_status_max,enabled=excluded.enabled""",
                    (monitor.id, monitor.domain_id, monitor.url, monitor.interval_seconds,
                     monitor.timeout_seconds, monitor.accepted_status_min,
                     monitor.accepted_status_max, int(monitor.enabled)))

    def append_result(self, result: ProbeResult) -> None:
        with self.transaction():
            with self._connection() as db:
                db.execute("""INSERT INTO monitor_results
                    (monitor_id,checked_at,state,status_code,latency_ms,error) VALUES(?,?,?,?,?,?)""",
                    (result.monitor_id, result.checked_at.isoformat(), result.state,
                     result.status_code, result.latency_ms, result.error))

    def results(self, monitor_id: str, limit: int = 100):
        limit = max(1, min(int(limit), 10000))
        with self._connection() as db:
            rows = db.execute("""SELECT * FROM (SELECT checked_at,monitor_id,state,status_code,
                latency_ms,error,id FROM monitor_results WHERE monitor_id=?
                ORDER BY checked_at DESC,id DESC LIMIT ?) ORDER BY checked_at,id""",
                (monitor_id, limit)).fetchall()
        return tuple(ProbeResult(row["monitor_id"], datetime.fromisoformat(row["checked_at"]),
            row["state"], row["status_code"], row["latency_ms"], row["error"]) for row in rows)

    def get_state(self, key: str) -> Mapping[str, object] | None:
        with self._connection() as db:
            row = db.execute("SELECT value_json FROM plugin_state WHERE key=?", (key,)).fetchone()
        if row is None:
            return None
        value = json.loads(row["value_json"])
        return value if isinstance(value, dict) else None

    def set_state(self, key: str, value: Mapping[str, object]) -> None:
        if not isinstance(key, str) or not key or not isinstance(value, Mapping):
            raise ValueError("plugin state requires a key and mapping value")
        payload = json.dumps(dict(value), sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False)
        with self.transaction():
            with self._connection() as db:
                db.execute("""INSERT INTO plugin_state(key,value_json,updated_at) VALUES(?,?,?)
                    ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json,
                    updated_at=excluded.updated_at""",
                    (key, payload, datetime.now(timezone.utc).isoformat()))

    def delete_state(self, key: str) -> None:
        if not isinstance(key, str) or not key:
            raise ValueError("plugin state key required")
        with self.transaction():
            with self._connection() as db:
                db.execute("DELETE FROM plugin_state WHERE key=?", (key,))

    def enqueue_event(self, event_type: str, payload: Mapping[str, object], idempotency_key: str) -> None:
        body = json.dumps(dict(payload), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
        with self.transaction():
            with self._connection() as db:
                db.execute("INSERT OR IGNORE INTO event_outbox VALUES(?,?,?,0,?)",
                    (idempotency_key, event_type, body, datetime.now(timezone.utc).isoformat()))

    def pending_events(self, limit: int = 100):
        with self._connection() as db:
            rows = db.execute("SELECT * FROM event_outbox ORDER BY created_at,idempotency_key LIMIT ?",
                               (max(1, min(int(limit), 1000)),)).fetchall()
        return tuple({"event_type": row["event_type"], "payload": json.loads(row["payload_json"]),
                      "idempotency_key": row["idempotency_key"], "attempts": row["attempts"]}
                     for row in rows)

    def mark_event_attempt(self, idempotency_key: str) -> None:
        with self.transaction():
            with self._connection() as db:
                db.execute("UPDATE event_outbox SET attempts=attempts+1 WHERE idempotency_key=?",
                           (idempotency_key,))

    def acknowledge_event(self, idempotency_key: str) -> None:
        with self.transaction():
            with self._connection() as db:
                db.execute("DELETE FROM event_outbox WHERE idempotency_key=?", (idempotency_key,))

    def acquire_worker_lease(self, job_name: str, owner_id: str, now: datetime,
                             lease_seconds: int) -> bool:
        if now.tzinfo is None or lease_seconds < 10:
            raise ValueError("worker lease requires UTC-aware time and at least 10 seconds")
        until = (now + timedelta(seconds=lease_seconds)).isoformat()
        now_text = now.isoformat()
        with self.transaction():
            with self._connection() as db:
                cursor = db.execute("""INSERT INTO worker_leases(job_name,owner_id,lease_until)
                    VALUES(?,?,?) ON CONFLICT(job_name) DO UPDATE SET
                    owner_id=excluded.owner_id,lease_until=excluded.lease_until
                    WHERE worker_leases.lease_until<=? OR worker_leases.owner_id=?""",
                    (job_name, owner_id, until, now_text, owner_id))
                return cursor.rowcount == 1

    def renew_worker_lease(self, job_name: str, owner_id: str, now: datetime,
                           lease_seconds: int) -> bool:
        if now.tzinfo is None or lease_seconds < 10:
            raise ValueError("worker lease requires UTC-aware time and at least 10 seconds")
        with self.transaction():
            with self._connection() as db:
                cursor = db.execute("UPDATE worker_leases SET lease_until=? "
                    "WHERE job_name=? AND owner_id=?",
                    ((now + timedelta(seconds=lease_seconds)).isoformat(), job_name, owner_id))
                return cursor.rowcount == 1

    def release_worker_lease(self, job_name: str, owner_id: str) -> None:
        with self.transaction():
            with self._connection() as db:
                db.execute("DELETE FROM worker_leases WHERE job_name=? AND owner_id=?",
                           (job_name, owner_id))

    def integrity_check(self) -> str:
        with self._connection() as db:
            return str(db.execute("PRAGMA integrity_check").fetchone()[0])
