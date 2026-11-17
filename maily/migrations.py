"""Explicit, sequential Maily schema migrations for Core-owned private storage."""
from __future__ import annotations

import hashlib
import inspect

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
