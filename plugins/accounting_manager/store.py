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
import json

from .scope import FinancialScope


_SCHEMA_VERSION = 7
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


def _migration_7(db):
    _run_sql(db, """
        CREATE TABLE IF NOT EXISTS accounting_ledger_bindings (
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            service_key TEXT NOT NULL, service_id TEXT NOT NULL,
            resource_id TEXT, state TEXT NOT NULL
                CHECK(state IN ('pending','active','unavailable')),
            operation_id TEXT NOT NULL, registry_attempted INTEGER NOT NULL DEFAULT 0
                CHECK(registry_attempted IN (0,1)),
            previous_resource_id TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(tenant_account_id,ledger_scope),
            UNIQUE(resource_id));
        CREATE TABLE IF NOT EXISTS accounting_registry_provision_outbox (
            operation_id TEXT PRIMARY KEY,
            tenant_account_id TEXT NOT NULL, ledger_scope TEXT NOT NULL,
            service_key TEXT NOT NULL, service_id TEXT NOT NULL,
            idempotency_key TEXT NOT NULL, actor_ref TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('provision','new_incarnation')),
            previous_resource_id TEXT,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK(status IN ('pending','completed')),
            attempt_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            completed_at TEXT,
            UNIQUE(idempotency_key));
        CREATE INDEX IF NOT EXISTS accounting_registry_provision_pending
            ON accounting_registry_provision_outbox(status,created_at);
    """)


MIGRATIONS = {1: _migration_1, 2: _migration_2, 3: _migration_3,
              4: _migration_4, 5: _migration_5, 6: _migration_6,
              7: _migration_7}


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

    def ledger_binding(self, scope: FinancialScope):
        from contextlib import closing
        tenant, ledger = self.validate_scope(scope)
        with closing(self._connect()) as db:
            row = db.execute("""SELECT * FROM accounting_ledger_bindings
                WHERE tenant_account_id=? AND ledger_scope=?""", (tenant, ledger)).fetchone()
            return dict(row) if row else None

    def pending_ledger_provision(self, scope: FinancialScope):
        """Return the durable retry tuple for this ledger, if an operation is pending."""
        from contextlib import closing
        tenant, ledger = self.validate_scope(scope)
        with closing(self._connect()) as db:
            row = db.execute("""SELECT o.* FROM accounting_registry_provision_outbox o
                JOIN accounting_ledger_bindings b ON b.operation_id=o.operation_id
                WHERE o.tenant_account_id=? AND o.ledger_scope=? AND o.status='pending'
                ORDER BY o.created_at DESC LIMIT 1""", (tenant, ledger)).fetchone()
            return dict(row) if row else None

    def validate_ledger_provision_idempotency(self, scope: FinancialScope, *,
            service_key: str, service_id: str, actor_ref: str,
            idempotency_key: str, action: str = "provision"):
        """Reject key reuse across a different account/scope/actor/action/service tuple."""
        tenant, ledger = self.validate_scope(scope)
        if action not in {"provision", "new_incarnation"}:
            raise ValueError("ledger_provision_request_invalid")
        from contextlib import closing
        with closing(self._connect()) as db:
            row = db.execute("""SELECT * FROM accounting_registry_provision_outbox
                WHERE idempotency_key=?""", (idempotency_key,)).fetchone()
        if row is None:
            return None
        if (row["tenant_account_id"] != tenant or row["ledger_scope"] != ledger
                or row["service_key"] != service_key or row["service_id"] != service_id
                or row["actor_ref"] != actor_ref or row["action"] != action):
            raise ValueError("ledger_provision_idempotency_conflict")
        return dict(row)

    def begin_ledger_provision(self, scope: FinancialScope, *, service_key: str,
                               service_id: str, actor_ref: str,
                               idempotency_key: str, new_incarnation: bool = False):
        """Durably prepare local ledger provisioning before calling Core Registry."""
        import uuid
        tenant, ledger = self.validate_scope(scope)
        if (not service_key.startswith("accounting-manager.") or not service_id
                or not actor_ref or len(actor_ref) > 200
                or not isinstance(idempotency_key, str)
                or not re.fullmatch(r"[A-Za-z0-9._:-]{12,200}", idempotency_key)):
            raise ValueError("ledger_provision_request_invalid")
        with self.transaction() as db:
            row = db.execute("""SELECT * FROM accounting_ledger_bindings
                WHERE tenant_account_id=? AND ledger_scope=?""", (tenant, ledger)).fetchone()
            expected_action = "new_incarnation" if new_incarnation else "provision"
            replay = db.execute("""SELECT * FROM accounting_registry_provision_outbox
                WHERE idempotency_key=?""", (idempotency_key,)).fetchone()
            if replay is not None:
                if (replay["tenant_account_id"] != tenant or replay["ledger_scope"] != ledger
                        or replay["service_key"] != service_key or replay["service_id"] != service_id
                        or replay["actor_ref"] != actor_ref or replay["action"] != expected_action):
                    raise ValueError("ledger_provision_idempotency_conflict")
                if replay["status"] == "completed":
                    return {**dict(row), "operation_id": replay["operation_id"],
                            "already_active": True}
                return {**dict(row), "operation_id": replay["operation_id"],
                        "already_active": False, "needs_explicit_incarnation": False}
            if row is not None and (row["service_key"] != service_key
                                    or row["service_id"] != service_id):
                raise ValueError("ledger_service_binding_mismatch")
            if new_incarnation:
                # Active-only discovery cannot prove that a missing row was revoked.
                raise ValueError("registry_revocation_status_unavailable")
            if row is not None and row["state"] == "pending":
                raise ValueError("ledger_provision_in_progress")
            if row is not None and row["state"] == "active" and not new_incarnation:
                return {**dict(row), "already_active": True}
            if row is not None and row["registry_attempted"] and not new_incarnation:
                return {**dict(row), "needs_explicit_incarnation": True}
            if row is not None and row["resource_id"] and not new_incarnation:
                return {**dict(row), "needs_explicit_incarnation": True}

            operation_id = "ledger-provision-" + uuid.uuid4().hex
            action = expected_action
            previous = row["resource_id"] if row is not None else None
            db.execute("""INSERT INTO accounting_registry_provision_outbox
                (operation_id,tenant_account_id,ledger_scope,service_key,service_id,
                 idempotency_key,actor_ref,action,previous_resource_id)
                VALUES(?,?,?,?,?,?,?,?,?)""", (operation_id, tenant, ledger,
                service_key, service_id, idempotency_key, actor_ref, action, previous))
            if row is None:
                db.execute("""INSERT INTO accounting_ledger_bindings
                    (tenant_account_id,ledger_scope,service_key,service_id,state,
                     operation_id,registry_attempted)
                    VALUES(?,?,?,?, 'pending', ?, 0)""",
                    (tenant, ledger, service_key, service_id, operation_id))
            elif new_incarnation:
                db.execute("""UPDATE accounting_ledger_bindings SET resource_id=NULL,
                    previous_resource_id=COALESCE(resource_id,previous_resource_id),
                    state='pending',operation_id=?,registry_attempted=0,
                    updated_at=CURRENT_TIMESTAMP WHERE tenant_account_id=? AND ledger_scope=?""",
                    (operation_id, tenant, ledger))
            db.execute("""INSERT INTO accounting_audit
                (tenant_account_id,ledger_scope,actor_ref,action,record_ref,detail_json)
                VALUES(?,?,?,?,?,?)""", (tenant, ledger, actor_ref,
                "ledger.registry.provision_requested", operation_id,
                json.dumps({"service_key": service_key, "action":
                    "new_incarnation" if new_incarnation else "provision",
                    "previous_resource_id": previous}, sort_keys=True)))
            result = db.execute("""SELECT * FROM accounting_ledger_bindings
                WHERE tenant_account_id=? AND ledger_scope=?""", (tenant, ledger)).fetchone()
            return {**dict(result), "operation_id": operation_id,
                    "already_active": False, "needs_explicit_incarnation": False}

    def mark_registry_provision_attempt(self, scope: FinancialScope, operation_id: str):
        tenant, ledger = self.validate_scope(scope)
        with self.transaction() as db:
            changed = db.execute("""UPDATE accounting_ledger_bindings SET
                registry_attempted=1,updated_at=CURRENT_TIMESTAMP
                WHERE tenant_account_id=? AND ledger_scope=? AND operation_id=?
                AND state='pending' AND registry_attempted=0""",
                (tenant, ledger, operation_id)).rowcount
            if changed == 1:
                db.execute("""UPDATE accounting_registry_provision_outbox
                    SET attempt_count=attempt_count+1 WHERE operation_id=? AND status='pending'""",
                    (operation_id,))
            return changed == 1

    def complete_ledger_provision(self, scope: FinancialScope, *, operation_id: str,
                                  resource_id: str, actor_ref: str):
        tenant, ledger = self.validate_scope(scope)
        if not isinstance(resource_id, str) or not resource_id.startswith("res_"):
            raise ValueError("registry_resource_id_invalid")
        with self.transaction() as db:
            row = db.execute("""SELECT * FROM accounting_ledger_bindings
                WHERE tenant_account_id=? AND ledger_scope=?""", (tenant, ledger)).fetchone()
            if row is None or row["operation_id"] != operation_id:
                raise ValueError("ledger_provision_operation_mismatch")
            if row["resource_id"] and row["resource_id"] != resource_id:
                raise ValueError("ledger_resource_incarnation_mismatch")
            db.execute("""UPDATE accounting_ledger_bindings SET resource_id=?,state='active',
                registry_attempted=0,previous_resource_id=NULL,updated_at=CURRENT_TIMESTAMP
                WHERE tenant_account_id=? AND ledger_scope=?""",
                (resource_id, tenant, ledger))
            db.execute("""UPDATE accounting_registry_provision_outbox
                SET status='completed',completed_at=CURRENT_TIMESTAMP WHERE operation_id=?""",
                (operation_id,))
            db.execute("""INSERT INTO accounting_audit
                (tenant_account_id,ledger_scope,actor_ref,action,record_ref,detail_json)
                VALUES(?,?,?,?,?,?)""", (tenant, ledger, actor_ref,
                "ledger.registry.provisioned", resource_id,
                json.dumps({"operation_id": operation_id}, sort_keys=True)))
