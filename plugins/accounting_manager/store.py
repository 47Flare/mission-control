"""Accounting persistence facade over Atlas PluginStorage.

Production callers must provide the host-owned storage handle. The path-backed
adapter is available only through ``for_testing`` for isolated domain tests.
Migrations are explicit and use contiguous versions in either backend.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import re
import sqlite3

from .scope import FinancialScope


_SCHEMA_VERSION = 6
_IDENTIFIER = re.compile(r"[a-z][a-z0-9_-]{0,62}\Z")


def _run_sql(connection, statements):
    for statement in statements.split(";"):
        if statement.strip():
            connection.execute(statement)


def _migration_1(db):
    _run_sql(db, """
        CREATE TABLE IF NOT EXISTS accounting_parties (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            party_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('customer','supplier')),
            name TEXT NOT NULL, external_ref TEXT,
            PRIMARY KEY(tenant_account_id, ledger_scope, party_id),
            UNIQUE(tenant_account_id, ledger_scope, external_ref));
        CREATE TABLE IF NOT EXISTS accounting_categories (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            category_id TEXT NOT NULL, name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('revenue','expense','both')),
            PRIMARY KEY(tenant_account_id, ledger_scope, category_id),
            UNIQUE(tenant_account_id, ledger_scope, name));
        CREATE TABLE IF NOT EXISTS accounting_entries (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            entry_id TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('revenue','expense','payment','refund','adjustment')),
            amount_minor INTEGER NOT NULL CHECK(amount_minor > 0), currency TEXT NOT NULL,
            effective_date TEXT NOT NULL, description TEXT NOT NULL,
            party_id TEXT, category_id TEXT, service_ref TEXT, resource_ref TEXT,
            due_date TEXT, recurring_key TEXT, status TEXT NOT NULL DEFAULT 'posted'
                CHECK(status IN ('posted','voided')),
            reverses_entry_id TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(tenant_account_id, ledger_scope, entry_id),
            FOREIGN KEY(tenant_account_id, ledger_scope, party_id)
                REFERENCES accounting_parties(tenant_account_id, ledger_scope, party_id),
            FOREIGN KEY(tenant_account_id, ledger_scope, category_id)
                REFERENCES accounting_categories(tenant_account_id, ledger_scope, category_id),
            FOREIGN KEY(tenant_account_id, ledger_scope, reverses_entry_id)
                REFERENCES accounting_entries(tenant_account_id, ledger_scope, entry_id),
            UNIQUE(tenant_account_id, ledger_scope, reverses_entry_id));
        CREATE TABLE IF NOT EXISTS accounting_idempotency (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            idempotency_key TEXT NOT NULL, request_digest TEXT NOT NULL,
            entry_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(tenant_account_id, ledger_scope, idempotency_key),
            FOREIGN KEY(tenant_account_id, ledger_scope, entry_id)
                REFERENCES accounting_entries(tenant_account_id, ledger_scope, entry_id));
        CREATE TABLE IF NOT EXISTS accounting_audit (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            actor_ref TEXT NOT NULL, action TEXT NOT NULL, record_ref TEXT NOT NULL,
            detail_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX IF NOT EXISTS accounting_entries_due
            ON accounting_entries(tenant_account_id, ledger_scope, due_date, status);
        CREATE INDEX IF NOT EXISTS accounting_entries_resource
            ON accounting_entries(tenant_account_id, ledger_scope, resource_ref, effective_date);
        CREATE INDEX IF NOT EXISTS accounting_entries_service
            ON accounting_entries(tenant_account_id, ledger_scope, service_ref, effective_date);
    """)


def _migration_2(db):
    _run_sql(db, """
        CREATE TABLE IF NOT EXISTS accounting_payment_allocations (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            payment_entry_id TEXT NOT NULL, invoice_entry_id TEXT NOT NULL,
            amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
            PRIMARY KEY(tenant_account_id,ledger_scope,payment_entry_id,invoice_entry_id),
            FOREIGN KEY(tenant_account_id,ledger_scope,payment_entry_id)
                REFERENCES accounting_entries(tenant_account_id,ledger_scope,entry_id),
            FOREIGN KEY(tenant_account_id,ledger_scope,invoice_entry_id)
                REFERENCES accounting_entries(tenant_account_id,ledger_scope,entry_id));
        CREATE INDEX IF NOT EXISTS accounting_payment_allocations_invoice
            ON accounting_payment_allocations(tenant_account_id,ledger_scope,invoice_entry_id);
    """)


def _migration_3(db):
    _run_sql(db, """
        CREATE TABLE IF NOT EXISTS accounting_recurring_schedules (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            recurring_key TEXT NOT NULL, kind TEXT NOT NULL,
            amount_minor INTEGER NOT NULL, currency TEXT NOT NULL,
            description TEXT NOT NULL, cadence_months INTEGER NOT NULL,
            next_due TEXT NOT NULL, party_id TEXT, category_id TEXT,
            service_ref TEXT, resource_ref TEXT, active INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(tenant_account_id,ledger_scope,recurring_key),
            FOREIGN KEY(tenant_account_id,ledger_scope,party_id)
                REFERENCES accounting_parties(tenant_account_id,ledger_scope,party_id),
            FOREIGN KEY(tenant_account_id,ledger_scope,category_id)
                REFERENCES accounting_categories(tenant_account_id,ledger_scope,category_id));
    """)


def _migration_4(db):
    _run_sql(db, """
        CREATE TABLE IF NOT EXISTS accounting_preferences (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            preference_key TEXT NOT NULL, preference_value TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(tenant_account_id,ledger_scope,preference_key));
    """)


def _migration_5(db):
    columns = {row["name"] for row in db.execute(
        "PRAGMA table_info(accounting_entries)").fetchall()}
    if "reverses_entry_id" not in columns:
        db.execute("ALTER TABLE accounting_entries ADD COLUMN reverses_entry_id TEXT")
    db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS accounting_entries_one_reversal
        ON accounting_entries(tenant_account_id,ledger_scope,reverses_entry_id)
        WHERE reverses_entry_id IS NOT NULL""")


def _migration_6(db):
    _run_sql(db, """
        CREATE TABLE IF NOT EXISTS accounting_event_outbox (
            event_id TEXT PRIMARY KEY,
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            event_type TEXT NOT NULL, idempotency_key TEXT NOT NULL,
            service_id TEXT,
            payload_json TEXT NOT NULL,
            delivery_state TEXT NOT NULL DEFAULT 'pending'
                CHECK(delivery_state IN ('pending','enqueued')),
            attempt_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            enqueued_at TEXT,
            UNIQUE(tenant_account_id,ledger_scope,event_type,idempotency_key));
        CREATE INDEX IF NOT EXISTS accounting_event_outbox_pending
            ON accounting_event_outbox(delivery_state,created_at);
    """)


MIGRATIONS = {1: _migration_1, 2: _migration_2, 3: _migration_3,
              4: _migration_4, 5: _migration_5, 6: _migration_6}


class _LocalTestStorage:
    """Path-backed test adapter; never selected by the plugin factory."""
    def __init__(self, database):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)

    def connect(self):
        db = sqlite3.connect(str(self.database), timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=15000")
        return db

    @contextmanager
    def transaction(self, mode="IMMEDIATE"):
        db = self.connect()
        try:
            db.execute(f"BEGIN {mode}")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def migrate(self, migrations, *, target_version=None):
        target = max(migrations, default=0) if target_version is None else target_version
        with self.transaction("EXCLUSIVE") as db:
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            # Preserve databases created by the 0.1.0 local test adapter.
            if version == 0:
                names = {row["name"] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "accounting_schema" in names:
                    row = db.execute("SELECT version FROM accounting_schema LIMIT 1").fetchone()
                    if row:
                        version = int(row[0])
                        db.execute(f"PRAGMA user_version={version}")
            if version > target:
                raise RuntimeError("accounting schema downgrade rejected")
            for next_version in range(version + 1, target + 1):
                migration = migrations.get(next_version)
                if migration is None:
                    raise RuntimeError("accounting migration missing")
                migration(db)
                db.execute(f"PRAGMA user_version={next_version}")
        return target


class AccountingStore:
    def __init__(self, storage):
        if not all(callable(getattr(storage, name, None)) for name in
                   ("connect", "transaction", "migrate")):
            raise TypeError("a host-owned plugin storage handle is required")
        self._storage = storage

    @classmethod
    def for_testing(cls, database: str | Path):
        return cls(_LocalTestStorage(database))

    def migrate(self):
        return self._storage.migrate(MIGRATIONS, target_version=_SCHEMA_VERSION)

    def _connect(self):
        return self._storage.connect()

    @contextmanager
    def transaction(self):
        with self._storage.transaction(mode="IMMEDIATE") as db:
            yield db

    @staticmethod
    def validate_scope(scope: FinancialScope):
        if not isinstance(scope, FinancialScope):
            raise TypeError("an explicit financial scope is required")
        return scope.tenant_account_id, scope.ledger_scope.value

    def counts(self, scope: FinancialScope) -> dict[str, int]:
        from contextlib import closing
        tenant, ledger = self.validate_scope(scope)
        with closing(self._connect()) as db:
            return {
                "parties": db.execute("SELECT count(*) FROM accounting_parties WHERE tenant_account_id=? AND ledger_scope=?", (tenant, ledger)).fetchone()[0],
                "categories": db.execute("SELECT count(*) FROM accounting_categories WHERE tenant_account_id=? AND ledger_scope=?", (tenant, ledger)).fetchone()[0],
                "entries": db.execute("SELECT count(*) FROM accounting_entries WHERE tenant_account_id=? AND ledger_scope=?", (tenant, ledger)).fetchone()[0],
            }
