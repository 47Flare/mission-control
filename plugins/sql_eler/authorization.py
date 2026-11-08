"""Core public-contract adapter; all authorization decisions remain in Core."""
from dataclasses import dataclass
import re
from collections.abc import Mapping

from .contracts import LegacyCoreDatabaseAPI
from .catalog import CoreCatalogAdapter
from .database_read_service import AuthorizedReadContext, AuthorizationRequired


_DATABASE_ID = re.compile(r"[0-9a-f]{32}\Z")
_SQL_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")


@dataclass(frozen=True)
class SqlAccessContext(AuthorizedReadContext):
    access_client_id: str
    delegated: bool
    server_id: str
    schema_name: str
    superadmin: bool = False
    delegation_id: str | None = None

    @property
    def sql_database(self):
        return self.schema_name


class CoreAuthorizationAdapter:
    """Deprecated G30 adapter for migration tests; Core v1 uses CoreV1AuthorizationAdapter."""

    def __init__(self, core_api: LegacyCoreDatabaseAPI):
        if not isinstance(core_api, LegacyCoreDatabaseAPI):
            raise ValueError("Core public contract is incomplete")
        self._core = core_api
        self._catalog = CoreCatalogAdapter(core_api)

    @staticmethod
    def _context(database_id, record):
        if not isinstance(database_id, str) or not _DATABASE_ID.fullmatch(database_id):
            raise AuthorizationRequired("database context unavailable")
        if not isinstance(record, Mapping):
            raise AuthorizationRequired("database access denied")
        try:
            context = SqlAccessContext(
                actor_id=record["actor_id"],
                account_id=record["account_id"],
                hosting_id=record["hosting_id"],
                resource_id=record["database_id"],
                access_client_id=record["access_client_id"],
                delegated=record["delegated"],
                server_id=record["server_id"],
                schema_name=record["schema_name"],
                superadmin=record.get("superadmin", False),
            )
        except (KeyError, TypeError, ValueError):
            raise AuthorizationRequired("database access denied") from None
        if (context.resource_id != database_id
                or type(context.delegated) is not bool
                or type(context.superadmin) is not bool
                or not context.access_client_id
                or not context.server_id
                or not _SQL_IDENTIFIER.fullmatch(context.schema_name)
                or (not context.superadmin
                    and context.delegated != (context.account_id != context.access_client_id))):
            raise AuthorizationRequired("database access denied")
        return context

    def resolve(self, database_id):
        try:
            resolved = self._catalog.resolve_access(database_id)
            if resolved is None:
                raise AuthorizationRequired("database access denied")
            context = self._context(database_id, resolved[1])
            if self._core.authorize_database_access(context) is not True:
                raise AuthorizationRequired("database access denied")
            return context
        except AuthorizationRequired:
            raise
        except Exception:
            raise AuthorizationRequired("database access denied") from None

    def __call__(self, context):
        if not isinstance(context, SqlAccessContext):
            return False
        try:
            current = self.resolve(context.resource_id)
            return current == context and self._core.authorize_database_access(context) is True
        except Exception:
            return False


class CoreV1AuthorizationAdapter:
    """Adapter to public ``CoreServices`` v1; catalog resolution is host-injected.

    The resolver is callable as ``catalog_resolver(database_id, identity,
    client_context)`` and also implements ``list_authorized(identity,
    client_context)``. Resolution returns current server-side catalog data;
    listing returns only resource IDs. No browser-supplied ownership data is
    accepted. Authorization and delegation decisions remain Core-owned.
    """

    def __init__(self, services, catalog_resolver, *, authorization_request_factory=None):
        if services is None or not callable(getattr(services, "identity", None) and
                                            getattr(services.identity, "current_identity", None)):
            raise ValueError("Core identity service is required")
        if not callable(getattr(services, "authorization", None) and
                        getattr(services.authorization, "authorize", None)):
            raise ValueError("Core authorization service is required")
        if (not callable(catalog_resolver)
                or not callable(getattr(catalog_resolver, "list_authorized", None))):
            raise ValueError("Core database catalog resolver is required")
        self._services = services
        self._catalog_resolver = catalog_resolver
        self._request_factory = authorization_request_factory

    def _request(self, **kwargs):
        if self._request_factory:
            return self._request_factory(**kwargs)
        from importlib import import_module
        contracts = import_module("core.contracts")
        return contracts.AuthorizationRequest(**kwargs)

    def resolve(self, database_id):
        try:
            identity = self._services.identity.current_identity()
            if identity is None or getattr(identity, "authenticated", None) is not True:
                raise AuthorizationRequired("authentication required")
            client_fn = getattr(self._services, "client_context", None)
            client = client_fn() if callable(client_fn) else None
            record = self._catalog_resolver(database_id, identity, client)
            if not isinstance(record, Mapping):
                raise AuthorizationRequired("database access denied")
            owner = record.get("owner_account_id")
            hosting_id = record.get("hosting_id")
            if (record.get("database_id") != database_id or not isinstance(owner, str)
                    or not owner or not isinstance(hosting_id, str) or not hosting_id):
                raise AuthorizationRequired("database access denied")
            hosting_fn = getattr(self._services, "hosting_context", None)
            hosting = hosting_fn(hosting_id) if callable(hosting_fn) else None
            if (hosting is None or getattr(hosting, "hosting_id", None) != hosting_id
                    or getattr(hosting, "owner_account_id", None) != owner):
                raise AuthorizationRequired("database access denied")
            role = getattr(identity, "role", "")
            is_superadmin = role == "superadmin"
            if not is_superadmin:
                if client is None or getattr(client, "owner_account_id", None) != owner:
                    raise AuthorizationRequired("database access denied")
                access_account = getattr(client, "access_account_id", None)
                delegated = getattr(client, "delegated", None)
                if not isinstance(access_account, str) or type(delegated) is not bool:
                    raise AuthorizationRequired("database access denied")
                if getattr(identity, "account_id", None) != access_account:
                    raise AuthorizationRequired("database access denied")
                if delegated != (access_account != owner):
                    raise AuthorizationRequired("database access denied")
            else:
                access_account = owner
                delegated = False

            server_id, schema = record.get("server_id"), record.get("schema_name")
            if (not isinstance(server_id, str) or not server_id
                    or not isinstance(schema, str) or not _SQL_IDENTIFIER.fullmatch(schema)):
                raise AuthorizationRequired("database access denied")
            actor_id = getattr(identity, "subject_id", None)
            if not isinstance(actor_id, str) or not actor_id:
                raise AuthorizationRequired("database access denied")
            decision = self._services.authorization.authorize(self._request(
                identity=identity, permission="databases:view", client=client,
                hosting=hosting, resource_id=database_id,
            ))
            if getattr(decision, "allowed", None) is not True:
                raise AuthorizationRequired("database access denied")
            delegation_id = getattr(decision, "delegation_id", None)
            if delegated:
                delegation = getattr(self._services, "delegation", None)
                if (not delegation_id or delegation is None
                        or delegation.revalidate(delegation_id) is not True):
                    raise AuthorizationRequired("database access denied")
            return SqlAccessContext(
                actor_id=actor_id, account_id=owner, hosting_id=hosting_id,
                resource_id=database_id, access_client_id=access_account,
                delegated=delegated, server_id=server_id, schema_name=schema,
                superadmin=is_superadmin,
                delegation_id=delegation_id if delegated else None,
            )
        except AuthorizationRequired:
            raise
        except Exception:
            raise AuthorizationRequired("database access denied") from None

    def __call__(self, context):
        if not isinstance(context, SqlAccessContext):
            return False
        try:
            current = self.resolve(context.resource_id)
            return current == context
        except Exception:
            return False

    def list_authorized(self):
        """Return current authorized contexts; reject incomplete/oversized lists."""
        try:
            identity = self._services.identity.current_identity()
            if identity is None or getattr(identity, "authenticated", None) is not True:
                raise AuthorizationRequired("authentication required")
            client_fn = getattr(self._services, "client_context", None)
            client = client_fn() if callable(client_fn) else None
            resource_ids = self._catalog_resolver.list_authorized(identity, client)
            if not isinstance(resource_ids, (list, tuple)) or len(resource_ids) > 200:
                raise AuthorizationRequired("database catalog unavailable")
            if any(not isinstance(value, str) for value in resource_ids):
                raise AuthorizationRequired("database catalog unavailable")
            if len(set(resource_ids)) != len(resource_ids):
                raise AuthorizationRequired("database catalog unavailable")
            return tuple(self.resolve(value) for value in resource_ids)
        except AuthorizationRequired:
            raise
        except Exception:
            raise AuthorizationRequired("database catalog unavailable") from None
