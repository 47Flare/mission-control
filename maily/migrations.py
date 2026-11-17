"""Explicit, sequential Maily schema migrations for Core-owned private storage."""
from __future__ import annotations

import hashlib
import inspect
import uuid

from .services import mail_lab_engine, remote_mail_operations


def _create_schema(connection):
    """Create Maily-owned tables only; never inspect or modify Core tables."""
    statements = (
        """CREATE TABLE IF NOT EXISTS email_domains (
            domain TEXT PRIMARY KEY, client_id TEXT,
            state TEXT NOT NULL CHECK(state IN ('active','suspended')),
            quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0),
            used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0),
            observed_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS email_accounts (
            id TEXT PRIMARY KEY, address TEXT NOT NULL UNIQUE COLLATE NOCASE,
            domain TEXT NOT NULL REFERENCES email_domains(domain) ON DELETE RESTRICT,
            client_id TEXT, state TEXT NOT NULL
                CHECK(state IN ('active','suspended','pending_delete')),
            quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0),
            used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0),
            observed_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS email_aliases (
            source TEXT PRIMARY KEY COLLATE NOCASE,
            account_id TEXT NOT NULL REFERENCES email_accounts(id) ON DELETE CASCADE,
            destination TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('alias','forward'))
        )""",
        """CREATE TABLE IF NOT EXISTS maily_email_account_service_links (
            account_id TEXT PRIMARY KEY REFERENCES email_accounts(id) ON DELETE CASCADE,
            service_id TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS email_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL,
            actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT ''
        )""",
        """CREATE TABLE IF NOT EXISTS settings_connection_audit (
            id INTEGER PRIMARY KEY, tested_at TEXT NOT NULL, actor TEXT NOT NULL,
            result TEXT NOT NULL CHECK(result IN ('ok','unavailable')),
            capabilities TEXT NOT NULL DEFAULT ''
        )""",
        """CREATE TABLE IF NOT EXISTS maily_domain_service_links (
            domain TEXT PRIMARY KEY COLLATE NOCASE,
            account_id TEXT NOT NULL,
            service_id TEXT NOT NULL,
            resource_id TEXT,
            created_at TEXT NOT NULL
        )""",
    )
    for statement in statements:
        connection.execute(statement)
    _apply_script(connection, mail_lab_engine.schema_statements())
    connection.execute("DROP INDEX IF EXISTS lab_mail_active_alias_source")
    connection.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS lab_mail_active_alias_source
           ON lab_mail_operations(address)
           WHERE action IN ('alias_create','alias_delete')
             AND state IN ('pending','uncertain')""")
    _apply_script(connection, remote_mail_operations.schema_statements())


def _apply_script(connection, script):
    """Execute trusted, package-owned DDL without sqlite3.executescript commits."""
    statements = (script.split(";") if isinstance(script, str) else script)
    for statement in statements:
        statement = statement.strip()
        if statement:
            connection.execute(statement)


MIGRATIONS = {1: _create_schema}


def _create_explicit_mailbox_links(connection):
    """Add explicit, revocable mappings without changing any mail resources."""
    columns = {row[1] for row in connection.execute(
        "PRAGMA table_info(maily_domain_service_links)")}
    if "association_id" not in columns:
        connection.execute(
            "ALTER TABLE maily_domain_service_links "
            "ADD COLUMN association_id TEXT NOT NULL DEFAULT ''")
    if "resource_revision" not in columns:
        connection.execute(
            "ALTER TABLE maily_domain_service_links "
            "ADD COLUMN resource_revision INTEGER NOT NULL DEFAULT 1")
    if "state" not in columns:
        connection.execute(
            "ALTER TABLE maily_domain_service_links "
            "ADD COLUMN state TEXT NOT NULL DEFAULT 'active'")
    if "revoked_at" not in columns:
        connection.execute(
            "ALTER TABLE maily_domain_service_links ADD COLUMN revoked_at TEXT")
    if "registry_state" not in columns:
        connection.execute(
            "ALTER TABLE maily_domain_service_links "
            "ADD COLUMN registry_state TEXT NOT NULL DEFAULT 'active'")
    for row in connection.execute(
            "SELECT domain FROM maily_domain_service_links WHERE association_id=''"
    ).fetchall():
        connection.execute(
            "UPDATE maily_domain_service_links SET association_id=? WHERE domain=?",
            (uuid.uuid4().hex, row[0]))
    connection.execute("""CREATE TABLE IF NOT EXISTS maily_mailbox_service_links (
        association_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL COLLATE NOCASE,
        remote_id TEXT NOT NULL,
        address TEXT NOT NULL COLLATE NOCASE,
        account_id TEXT NOT NULL,
        service_id TEXT NOT NULL,
        resource_id TEXT,
        resource_revision INTEGER NOT NULL DEFAULT 1 CHECK(resource_revision>=1),
        registry_state TEXT NOT NULL DEFAULT 'active'
            CHECK(registry_state IN ('active','revoked')),
        state TEXT NOT NULL CHECK(state IN ('active','revoked')),
        created_at TEXT NOT NULL,
        revoked_at TEXT
    )""")
    connection.execute("""CREATE UNIQUE INDEX IF NOT EXISTS
        maily_active_mailbox_remote ON maily_mailbox_service_links(domain,remote_id)
        WHERE state='active'""")
    connection.execute("""CREATE TABLE IF NOT EXISTS maily_association_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        association_id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        service_id TEXT NOT NULL,
        resource_ref TEXT NOT NULL
    )""")


MIGRATIONS[2] = _create_explicit_mailbox_links


def _create_operation_resource_scopes(connection):
    """Persist the immutable Core associations used by each remote operation."""
    connection.execute("""CREATE TABLE IF NOT EXISTS maily_remote_operation_scopes (
        operation_id TEXT PRIMARY KEY,
        operation_kind TEXT NOT NULL,
        account_id TEXT NOT NULL,
        service_id TEXT NOT NULL,
        domain TEXT NOT NULL COLLATE NOCASE,
        domain_association_id TEXT NOT NULL,
        domain_resource_id TEXT NOT NULL,
        mailbox_association_id TEXT,
        mailbox_resource_id TEXT,
        mailbox_remote_id TEXT,
        mailbox_address TEXT,
        created_at TEXT NOT NULL
    )""")
    connection.execute("""CREATE INDEX IF NOT EXISTS maily_operation_scope_account
        ON maily_remote_operation_scopes(account_id,service_id,domain)""")


MIGRATIONS[3] = _create_operation_resource_scopes
MIGRATION_HASHES = {
    version: hashlib.sha256(inspect.getsource(migration).encode("utf-8")).hexdigest()
    for version, migration in MIGRATIONS.items()
}


def migrate(storage):
    """Apply the contiguous schema in one Core-provided exclusive transaction."""
    runner = getattr(storage, "migrate", None)
    if not callable(runner):
        raise RuntimeError("core_plugin_storage_migrations_unavailable")
    return runner(MIGRATIONS)


def manifest_hashes():
    """Return hashes safe for lifecycle diagnostics; no data or secrets."""
    return dict(MIGRATION_HASHES)
