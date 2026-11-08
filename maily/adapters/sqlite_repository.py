"""SQLite implementation of Maily's transaction boundary.

The host owns the database path and connection policy. This adapter receives a
connection factory; importing it neither opens a database nor creates schema.
Schema initialization is deliberately delegated to an explicit host callback.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Callable, Iterator

from maily.contracts import EmailMailbox


class SQLiteMailRepository:
    """Provide transaction-scoped SQLite access and stable named reads."""

    def __init__(self, connection_factory: Callable[[], Any], *,
                 initializer: Callable[[str], None] | None = None):
        if not callable(connection_factory):
            raise TypeError("connection_factory must be callable")
        self._connection_factory = connection_factory
        self._initializer = initializer

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        """Yield one connection context, preserving its commit/rollback rules."""
        connection_context = self._connection_factory()
        with connection_context as connection:
            yield connection

    def initialize_plugin(self, plugin_name: str) -> None:
        if plugin_name != "maily":
            raise ValueError("unsupported plugin initializer")
        if self._initializer is not None:
            self._initializer(plugin_name)

    def resolve_active_mailbox(self, owner_client_id: str,
                               address: str) -> EmailMailbox | None:
        with self.transaction() as db:
            row = db.execute(
                """SELECT address,domain,quota_bytes FROM email_accounts
                   WHERE client_id=? AND address=? COLLATE NOCASE
                     AND state='active' LIMIT 1""",
                (owner_client_id, address),
            ).fetchone()
        if row is None:
            return None
        return EmailMailbox(address=row["address"], domain=row["domain"],
                            quota_bytes=row["quota_bytes"])
