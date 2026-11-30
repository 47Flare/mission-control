"""Versioned SQLite operational store owned by this plugin.

The store is opt-in and accepts only a caller-selected database path. It never
touches Atlas/Core storage. This initial adapter is for synthetic local use.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from pathlib import Path
import re
import sqlite3

from .scope import FinancialScope, LedgerScope


_SCHEMA_VERSION = 4
_IDENTIFIER = re.compile(r"[a-z][a-z0-9_-]{0,62}\Z")


class AccountingStore:
    def __init__(self, database: str | Path):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._migrate()

    def _connect(self):
        db = sqlite3.connect(str(self.database), timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=15000")
        return db

    def _migrate(self):
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS accounting_schema (version INTEGER NOT NULL)")
            row = db.execute("SELECT version FROM accounting_schema LIMIT 1").fetchone()
            if row and row["version"] > _SCHEMA_VERSION:
                raise RuntimeError("accounting database schema is newer than this plugin")
            statements = ["""
                CREATE TABLE IF NOT EXISTS accounting_parties (
                    tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
                    party_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('customer','supplier')),
                    name TEXT NOT NULL, external_ref TEXT,
                    PRIMARY KEY(tenant_account_id, ledger_scope, party_id),
                    UNIQUE(tenant_account_id, ledger_scope, external_ref)
                );
                CREATE TABLE IF NOT EXISTS accounting_categories (
                    tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
                    category_id TEXT NOT NULL, name TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK(kind IN ('revenue','expense','both')),
                    PRIMARY KEY(tenant_account_id, ledger_scope, category_id),
                    UNIQUE(tenant_account_id, ledger_scope, name)
                );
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
                    UNIQUE(tenant_account_id, ledger_scope, reverses_entry_id)
                );
                CREATE TABLE IF NOT EXISTS accounting_idempotency (
                    tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL, request_digest TEXT NOT NULL,
                    entry_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY(tenant_account_id, ledger_scope, idempotency_key),
                    FOREIGN KEY(tenant_account_id, ledger_scope, entry_id)
                        REFERENCES accounting_entries(tenant_account_id, ledger_scope, entry_id)
                );
                CREATE TABLE IF NOT EXISTS accounting_payment_allocations (
                    tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
                    payment_entry_id TEXT NOT NULL, invoice_entry_id TEXT NOT NULL,
                    amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
                    PRIMARY KEY(tenant_account_id,ledger_scope,payment_entry_id,invoice_entry_id),
                    FOREIGN KEY(tenant_account_id,ledger_scope,payment_entry_id)
                        REFERENCES accounting_entries(tenant_account_id,ledger_scope,entry_id),
                    FOREIGN KEY(tenant_account_id,ledger_scope,invoice_entry_id)
                        REFERENCES accounting_entries(tenant_account_id,ledger_scope,entry_id)
                );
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
                        REFERENCES accounting_categories(tenant_account_id,ledger_scope,category_id)
                );
                CREATE TABLE IF NOT EXISTS accounting_preferences (
                    tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
                    preference_key TEXT NOT NULL, preference_value TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY(tenant_account_id,ledger_scope,preference_key)
                );
                CREATE TABLE IF NOT EXISTS accounting_audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
                    actor_ref TEXT NOT NULL, action TEXT NOT NULL, record_ref TEXT NOT NULL,
                    detail_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE INDEX IF NOT EXISTS accounting_entries_due
                    ON accounting_entries(tenant_account_id, ledger_scope, due_date, status);
                CREATE INDEX IF NOT EXISTS accounting_entries_resource
                    ON accounting_entries(tenant_account_id, ledger_scope, resource_ref, effective_date);
                CREATE INDEX IF NOT EXISTS accounting_entries_service
                    ON accounting_entries(tenant_account_id, ledger_scope, service_ref, effective_date);
                CREATE INDEX IF NOT EXISTS accounting_payment_allocations_invoice
                    ON accounting_payment_allocations(tenant_account_id, ledger_scope, invoice_entry_id);
            """]
            for statement in statements:
                for sql in statement.split(";"):
                    if sql.strip():
                        db.execute(sql)
            entry_columns = {item["name"] for item in db.execute(
                "PRAGMA table_info(accounting_entries)").fetchall()}
            if "reverses_entry_id" not in entry_columns:
                db.execute("ALTER TABLE accounting_entries ADD COLUMN reverses_entry_id TEXT")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS accounting_entries_one_reversal
                ON accounting_entries(tenant_account_id,ledger_scope,reverses_entry_id)
                WHERE reverses_entry_id IS NOT NULL""")
            if not row:
                db.execute("INSERT INTO accounting_schema(version) VALUES (?)", (_SCHEMA_VERSION,))
            else:
                db.execute("UPDATE accounting_schema SET version=?", (_SCHEMA_VERSION,))
            db.commit()

    @contextmanager
    def transaction(self):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def validate_scope(scope: FinancialScope):
        if not isinstance(scope, FinancialScope):
            raise TypeError("an explicit financial scope is required")
        return scope.tenant_account_id, scope.ledger_scope.value

    def counts(self, scope: FinancialScope) -> dict[str, int]:
        tenant, ledger = self.validate_scope(scope)
        with closing(self._connect()) as db:
            return {
                "parties": db.execute("SELECT count(*) FROM accounting_parties WHERE tenant_account_id=? AND ledger_scope=?", (tenant, ledger)).fetchone()[0],
                "categories": db.execute("SELECT count(*) FROM accounting_categories WHERE tenant_account_id=? AND ledger_scope=?", (tenant, ledger)).fetchone()[0],
                "entries": db.execute("SELECT count(*) FROM accounting_entries WHERE tenant_account_id=? AND ledger_scope=?", (tenant, ledger)).fetchone()[0],
            }
