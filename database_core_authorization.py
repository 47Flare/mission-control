"""Adapter from the Mission Control Core authorization API to SQL reads.

This module is opt-in and imports no application module at import time. It does
not implement permissions: each check delegates to clients.user_module_allowed
and databases.client_rows/records from the running Core.
"""
from dataclasses import dataclass
import re

from database_read_service import AuthorizedReadContext, AuthorizationRequired


_DATABASE_ID = re.compile(r"[0-9a-f]{32}\Z")
_SQL_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")


@dataclass(frozen=True)
class CoreAuthorizedDatabase(AuthorizedReadContext):
    """Immutable server-resolved context consumed by the provider factory."""

    access_client_id: str
    delegated: bool
    server_id: str
    sql_database: str
    superadmin: bool


class DatabaseCoreAuthorizationAdapter:
    """Resolve and revalidate a SQL resource using current Core functions.

    ``superadmin_context_provider`` is optional and trusted backend code only.
    If supplied, it must call ``clients.admin_required()`` and return a
    server-derived CoreAuthorizedDatabase; browser values are never authority.
    """

    def __init__(self, clients_api, databases_api, *,
                 superadmin_context_provider=None):
        if clients_api is None or databases_api is None:
            raise ValueError("Core clients and database APIs are required")
        self._clients = clients_api
        self._databases = databases_api
        self._superadmin_context_provider = superadmin_context_provider

    @classmethod
    def from_core(cls, *, superadmin_context_provider=None):
        """Explicitly bind the running Core modules; importing stays side-effect free."""
        import clients
        import databases
        return cls(clients, databases,
                   superadmin_context_provider=superadmin_context_provider)

    @staticmethod
    def _database_id(value):
        if not isinstance(value, str) or not _DATABASE_ID.fullmatch(value):
            raise AuthorizationRequired("database context unavailable")
        return value

    def _catalog_record(self, database_id):
        record = next((row for row in self._databases.records()
                       if row.get("id") == database_id), None)
        if not record:
            raise AuthorizationRequired("database context unavailable")
        server_id = record.get("server_id")
        schema = record.get("name")
        if (not isinstance(server_id, str) or not server_id
                or not isinstance(schema, str) or not _SQL_IDENTIFIER.fullmatch(schema)):
            raise AuthorizationRequired("database context unavailable")
        return record, server_id, schema

    def _client_context(self, database_id):
        try:
            current = self._clients.current_account_context(required=False)
        except Exception:
            return None
        if not isinstance(current, dict):
            return None
        user_id = current.get("user_id")
        account = current.get("client")
        access_id = current.get("access_client_id")
        if account is None:
            return None
        try:
            account_id = account["id"]
        except (KeyError, TypeError, IndexError):
            return None
        if not all(isinstance(x, str) and x for x in (user_id, account_id, access_id)):
            return None
        delegated = current.get("delegated")
        if type(delegated) is not bool or delegated != (account_id != access_id):
            return None
        try:
            with self._clients.connect() as db:
                allowed = self._clients.user_module_allowed(
                    db, user_id, account_id, access_id, "databases", "view")
            if allowed is not True:
                return None
            visible = next((row for row in self._databases.client_rows(account_id)
                            if row.get("id") == database_id), None)
            if not visible:
                return None
            hosting_ids = visible.get("hosting_ids")
            if not isinstance(hosting_ids, (tuple, list)) or not hosting_ids:
                return None
            hosting_id = sorted(x for x in hosting_ids if isinstance(x, str) and x)[0]
            record, server_id, schema = self._catalog_record(database_id)
            # The Core client_rows method rejects hidden links, unknown owners,
            # mixed owners and associations not owned by this account.
            return CoreAuthorizedDatabase(
                actor_id=user_id, account_id=account_id, hosting_id=hosting_id,
                resource_id=database_id, access_client_id=access_id,
                delegated=delegated,
                server_id=server_id, sql_database=schema, superadmin=False,
            )
        except AuthorizationRequired:
            return None
        except Exception:
            return None

    def resolve(self, database_id):
        """Resolve a client/delegate context, or an explicit trusted admin context."""
        database_id = self._database_id(database_id)
        client_context = self._client_context(database_id)
        if client_context is not None:
            return client_context

        if not callable(self._superadmin_context_provider):
            raise AuthorizationRequired("database access denied")
        try:
            context = self._superadmin_context_provider(database_id)
            if not isinstance(context, CoreAuthorizedDatabase):
                raise AuthorizationRequired("database access denied")
            if context.resource_id != database_id or not context.superadmin:
                raise AuthorizationRequired("database access denied")
            record, server_id, schema = self._catalog_record(database_id)
            assigned = self._databases.assigned_client(database_id)
            links = record.get("links", ())
            known_hosting = any(
                link.get("hosting_id") == context.hosting_id
                and link.get("client_id") == context.account_id
                and link.get("client_active") == 1
                for link in links if isinstance(link, dict)
            )
            if (assigned != context.account_id or not known_hosting
                    or context.server_id != server_id or context.sql_database != schema):
                raise AuthorizationRequired("database access denied")
            return context
        except AuthorizationRequired:
            raise
        except Exception as exc:
            raise AuthorizationRequired("database access denied") from exc

    def __call__(self, context):
        """Re-resolve current identity, permission, delegation and association."""
        if not isinstance(context, CoreAuthorizedDatabase):
            return False
        try:
            return self.resolve(context.resource_id) == context
        except Exception:
            return False
