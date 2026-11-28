"""Server-side phpMyAdmin Signon credential broker primitives.

This module deliberately contains no Flask imports, network listener, secret
store access, or process configuration. The host composition supplies the
receipt redeemer, Registry resolver, SQL adapter resolver, Plugin Storage and
sanitized audit sink. Credentials are returned once to a trusted SignonScript
transport and are never written to persistent storage.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import re
import secrets
from typing import Callable, Protocol

from .errors import MariaDBError
from .policy import validate_identifier, validate_privileges
from .audit import SqlAuditUnavailable, emit_sql_event


_OPAQUE = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")
_LEASE_ID = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")
_READ_PERMISSION = "sql-manager:view"
_WRITE_PERMISSION = "sql-manager:sql-write"
_TARGET_BY_PERMISSION = {
    _READ_PERMISSION: "sql-manager.database",
    _WRITE_PERMISSION: "sql-manager.database.write",
}
_ADMIN_PRINCIPAL = "atlas_admin_scoped"
_ADMIN_CLAIMS = frozenset({"actor_role", "authorization_mode", "operation"})
_PRIVILEGES_BY_PERMISSION = {
    _READ_PERMISSION: frozenset({"SELECT", "SHOW VIEW"}),
    # Bounded content/DDL access on the one registry-bound database.
    _WRITE_PERMISSION: frozenset({"SELECT", "SHOW VIEW", "INSERT", "UPDATE",
                                  "DELETE", "CREATE", "ALTER", "DROP", "INDEX"}),
}
_ADMIN_PRIVILEGES_BY_OPERATION = {
    "view": frozenset({"SELECT", "SHOW VIEW"}),
    "sql-write": _PRIVILEGES_BY_PERMISSION[_WRITE_PERMISSION],
}
_REQUIRED_CLAIMS = frozenset({
    "plugin_id", "service_key", "service_id",
    "subject_id", "account_id", "resource_id", "resource_type", "permission",
    "gateway_session_ref", "broker_claims_expires_at", "gateway_session_expires_at",
})
# The v1.1 document describes only operational claims, but the published Core
# implementation also returns these three fixed target bindings. Accept that
# exact additive shape while checking the two security bindings locally.
_OPTIONAL_GATEWAY_BINDINGS = frozenset({"broker_id", "gateway_id", "target_id"})
_LOGGER = logging.getLogger("flare_sql_manager.signon_broker")
_SAFE_DIAGNOSTIC_CODES = frozenset({
    "gateway_receipt_denied", "gateway_claims_invalid", "gateway_claims_expired",
    "gateway_session_expired", "database_resource_not_authorized",
    "sql_server_not_authorized", "no_effective_database_privileges",
    "temporary_sql_principal_reserved", "temporary_sql_grant_provider_unavailable",
    "sql_account_scope_invalid", "signon_unavailable",
})


def _safe_diagnostic_code(error: BrokerError) -> str:
    code = str(error)
    return code if code in _SAFE_DIAGNOSTIC_CODES else "broker_error"


def _is_reserved_temporary_principal(username: str, prefix: str) -> bool:
    return (isinstance(username, str) and isinstance(prefix, str) and bool(prefix)
            and username.casefold().startswith((prefix + "pma").casefold()))


class BrokerError(RuntimeError):
    """Safe error code; never embeds an upstream response or secret."""


class LeaseStorage(Protocol):
    def create_pending(self, lease: dict) -> None: ...
    def activate(self, lease_id: str) -> None: ...
    def set_state(self, lease_id: str, state: str) -> None: ...
    def get(self, lease_id: str) -> dict | None: ...
    def active_for_session(self, session_ref: str) -> tuple[dict, ...]: ...
    def expired(self, now: str, limit: int) -> tuple[dict, ...]: ...


@dataclass(frozen=True)
class SignonClaims:
    plugin_id: str
    service_key: str
    service_id: str
    subject_id: str
    account_id: str
    resource_id: str
    resource_type: str
    permission: str
    gateway_session_ref: str
    broker_claims_expires_at: str
    gateway_session_expires_at: str
    actor_role: str | None = None
    authorization_mode: str | None = None
    operation: str | None = None

    @property
    def admin_scoped(self):
        return self.actor_role == "superadmin" and self.authorization_mode == "admin_scoped"

    @classmethod
    def parse(cls, value: object, *, now: datetime) -> "SignonClaims":
        if not isinstance(value, dict):
            raise BrokerError("gateway_claims_invalid")
        keys = set(value)
        valid_client_shapes = {_REQUIRED_CLAIMS,
                               _REQUIRED_CLAIMS | _OPTIONAL_GATEWAY_BINDINGS}
        valid_admin_shapes = {shape | _ADMIN_CLAIMS for shape in valid_client_shapes}
        if keys not in valid_client_shapes | valid_admin_shapes:
            raise BrokerError("gateway_claims_invalid")
        if any(not isinstance(value[key], str) or not value[key] or len(value[key]) > 256
               for key in keys):
            raise BrokerError("gateway_claims_invalid")
        permission = value.get("permission")
        if _OPTIONAL_GATEWAY_BINDINGS.issubset(keys) and (
                value["broker_id"] != "sql-manager-broker"
                or value["target_id"] != _TARGET_BY_PERMISSION.get(permission)):
            raise BrokerError("gateway_claims_invalid")
        # v1.1 binds broker_id and target_id to the mTLS certificate/host
        # policy; neither is part of the redeemed operational claims body.
        if (value["plugin_id"] != "sql-manager"
                or value["service_key"] != "sql-manager.sql"
                or value["resource_type"] != "database"
                or permission not in _PRIVILEGES_BY_PERMISSION
                or _OPAQUE.fullmatch(value["gateway_session_ref"]) is None):
            raise BrokerError("gateway_claims_invalid")
        if _ADMIN_CLAIMS.issubset(keys):
            operation = value["operation"]
            expected_permission = {"view": _READ_PERMISSION,
                                   "sql-write": _WRITE_PERMISSION}.get(operation)
            if (value["actor_role"] != "superadmin"
                    or value["authorization_mode"] != "admin_scoped"
                    or expected_permission != permission
                    or ("target_id" in value
                        and value["target_id"] != _TARGET_BY_PERMISSION[permission])):
                raise BrokerError("gateway_claims_invalid")
        try:
            claim_expiry = _parse_time(value["broker_claims_expires_at"])
            session_expiry = _parse_time(value["gateway_session_expires_at"])
        except ValueError:
            raise BrokerError("gateway_claims_invalid") from None
        if not now < claim_expiry <= now + timedelta(seconds=5):
            raise BrokerError("gateway_claims_expired")
        if session_expiry <= now:
            raise BrokerError("gateway_session_expired")
        # Discard only the recognized redundant bindings after validating
        # them. No arbitrary additional Gateway claim may pass this parser.
        return cls(**{key: value[key] for key in _REQUIRED_CLAIMS},
                   actor_role=value.get("actor_role"),
                   authorization_mode=value.get("authorization_mode"),
                   operation=value.get("operation"))


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timezone_required")
    return parsed.astimezone(timezone.utc)


def migration_1(db):
    db.execute("""CREATE TABLE IF NOT EXISTS sql_signon_leases (
        lease_id TEXT PRIMARY KEY,
        gateway_session_ref TEXT NOT NULL,
        account_id TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        service_id TEXT NOT NULL,
        server_id TEXT NOT NULL,
        database_name TEXT NOT NULL,
        temporary_username TEXT NOT NULL,
        sql_host TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','active','revoking','revoked','failed')),
        created_at TEXT NOT NULL,
        revoked_at TEXT
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS sql_signon_session_state "
               "ON sql_signon_leases(gateway_session_ref,state)")
    db.execute("CREATE INDEX IF NOT EXISTS sql_signon_expiry "
               "ON sql_signon_leases(state,expires_at)")


def migration_2(db):
    columns = {row[1] for row in db.execute("PRAGMA table_info(sql_signon_leases)")}
    if "subject_id" not in columns:
        db.execute("ALTER TABLE sql_signon_leases ADD COLUMN subject_id TEXT NOT NULL DEFAULT ''")
    if "permission" not in columns:
        db.execute("ALTER TABLE sql_signon_leases ADD COLUMN permission TEXT NOT NULL "
                   "DEFAULT 'sql-manager:view'")


class SQLiteLeaseStorage:
    """Repository over the host-injected, plugin-scoped storage handle."""

    def __init__(self, storage):
        if not all(callable(getattr(storage, name, None)) for name in ("migrate", "transaction", "connect")):
            raise TypeError("core.plugin_storage_required")
        self._storage = storage
        self._storage.migrate({1: migration_1, 2: migration_2})

    def create_pending(self, lease):
        fields = ("lease_id", "gateway_session_ref", "account_id", "resource_id",
                  "service_id", "server_id", "database_name", "temporary_username", "sql_host", "expires_at",
                  "state", "created_at", "subject_id", "permission")
        with self._storage.transaction() as db:
            db.execute("INSERT INTO sql_signon_leases (" + ",".join(fields) + ") VALUES (" +
                       ",".join("?" for _ in fields) + ")", tuple(lease[key] for key in fields))

    def activate(self, lease_id):
        with self._storage.transaction() as db:
            if db.execute("UPDATE sql_signon_leases SET state='active' WHERE lease_id=? AND state='pending'",
                          (lease_id,)).rowcount != 1:
                raise BrokerError("lease_state_conflict")

    def set_state(self, lease_id, state):
        if state not in {"revoking", "revoked", "failed"}:
            raise ValueError("lease_state_invalid")
        with self._storage.transaction() as db:
            db.execute("UPDATE sql_signon_leases SET state=?, revoked_at=CASE WHEN ?='revoked' "
                       "THEN ? ELSE revoked_at END WHERE lease_id=?",
                       (state, state, _iso(datetime.now(timezone.utc)), lease_id))

    @staticmethod
    def _row(row):
        return dict(row) if row is not None else None

    def get(self, lease_id):
        with self._storage.connect() as db:
            return self._row(db.execute("SELECT * FROM sql_signon_leases WHERE lease_id=?",
                                        (lease_id,)).fetchone())

    def active_for_session(self, session_ref):
        with self._storage.connect() as db:
            rows = db.execute("SELECT * FROM sql_signon_leases WHERE gateway_session_ref=? "
                              "AND state IN ('pending','active','revoking') ORDER BY created_at",
                              (session_ref,)).fetchall()
        return tuple(self._row(row) for row in rows)

    def expired(self, now, limit):
        with self._storage.connect() as db:
            rows = db.execute("SELECT * FROM sql_signon_leases WHERE state IN ('pending','active','revoking') "
                              "AND expires_at<=? ORDER BY expires_at LIMIT ?", (now, limit)).fetchall()
        return tuple(self._row(row) for row in rows)


class CredentialBroker:
    """Issue least-privilege MariaDB credentials from redeemed Gateway claims.

    ``database_resolver`` must call the public Registry API in an authenticated
    host context and return a record only after checking its account, service,
    type and active status. ``sql_provider`` resolves only host-trusted server
    configuration. The requested SQL username is a selector, never authority:
    its present grants are re-read and validated from MariaDB before issuance.
    """

    def __init__(self, *, receipt_redeemer: Callable[[str], dict],
                 database_resolver: Callable[[str, str, str], dict],
                 sql_provider, storage: LeaseStorage, audit=None,
                 clock: Callable[[], datetime] | None = None,
                 lease_seconds: int = 600, phpmyadmin_host: str | None = None):
        if not callable(receipt_redeemer) or not callable(database_resolver):
            raise TypeError("signon_authority_ports_required")
        if type(lease_seconds) is not int or not 30 <= lease_seconds <= 900:
            raise ValueError("signon_lease_ttl_invalid")
        if (not isinstance(phpmyadmin_host, str) or not phpmyadmin_host
                or len(phpmyadmin_host) > 253):
            raise ValueError("phpmyadmin_sql_host_required")
        self._redeem = receipt_redeemer
        self._database = database_resolver
        self._sql = sql_provider
        self._store = storage
        self._audit = audit
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._ttl = lease_seconds
        self._pma_host = phpmyadmin_host

    def _emit(self, event, result, *, resource_id=None, operation=None,
              permission=None, required=False, operation_completed=False):
        return emit_sql_event(
            self._audit, event, result, resource_id=resource_id,
            resource_type="database" if resource_id else None,
            operation=operation, permission=permission, required=required,
            operation_completed=operation_completed)

    def issue(self, receipt: str, source_username: str) -> dict:
        if not isinstance(receipt, str) or _OPAQUE.fullmatch(receipt) is None:
            self._emit("sql_manager.signon_issue", "denied")
            raise BrokerError("signon_denied")
        try:
            source_username = validate_identifier(source_username, kind="user")
            raw = self._redeem(receipt)
            now = self._clock().astimezone(timezone.utc)
            claims = SignonClaims.parse(raw, now=now)
            resource = self._database(claims.account_id, claims.resource_id, claims.service_id)
            if (not isinstance(resource, dict) or resource.get("account_id") != claims.account_id
                    or resource.get("resource_id") != claims.resource_id
                    or resource.get("service_id") != claims.service_id
                    or resource.get("resource_type") != "database"
                    or resource.get("status") != "active"):
                raise BrokerError("database_resource_not_authorized")
            database = validate_identifier(resource.get("database_name"), kind="database")
            server_id = resource.get("server_id")
            if not isinstance(server_id, str) or not server_id:
                raise BrokerError("database_resource_not_authorized")
            adapter = self._sql.for_server(claims.account_id, server_id)
            if getattr(getattr(adapter, "config", None), "server_id", server_id) != server_id:
                raise BrokerError("sql_server_not_authorized")
            config = adapter.config
            prefix = getattr(config, "sql_user_prefix", "")
            host = getattr(config, "sql_user_host", "")
            if (not prefix or not host or host != self._pma_host):
                raise BrokerError("sql_account_scope_invalid")
            if claims.admin_scoped:
                if source_username != _ADMIN_PRINCIPAL:
                    raise BrokerError("gateway_claims_invalid")
                privileges = tuple(sorted(_ADMIN_PRIVILEGES_BY_OPERATION[claims.operation]))
            else:
                if not source_username.startswith(prefix):
                    raise BrokerError("sql_account_scope_invalid")
                if _is_reserved_temporary_principal(source_username, prefix):
                    raise BrokerError("temporary_sql_principal_reserved")
                # get_sql_user_privileges enforces the account prefix, DB prefix,
                # and rejects global, wildcard, table, column, routine and GRANT OPTION grants.
                effective = adapter.get_sql_user_privileges(source_username, database)["privileges"]
                privileges = tuple(sorted(set(effective) &
                                           _PRIVILEGES_BY_PERMISSION[claims.permission]))
            if not privileges:
                raise BrokerError("no_effective_database_privileges")
            self._emit("sql_manager.signon_issue", "pending",
                       resource_id=claims.resource_id, operation=claims.operation,
                       permission=claims.permission, required=True)
            temp_user = self._temporary_user(prefix)
            password = secrets.token_urlsafe(36)
            lease_id = secrets.token_urlsafe(32)
            expires = min(now.replace(microsecond=0) + timedelta(seconds=self._ttl),
                          _parse_time(claims.gateway_session_expires_at))
            if expires <= now:
                raise BrokerError("gateway_session_expired")
            lease = {
                "lease_id": lease_id,
                "gateway_session_ref": claims.gateway_session_ref,
                "account_id": claims.account_id,
                "resource_id": claims.resource_id,
                "service_id": claims.service_id,
                "server_id": server_id,
                "database_name": database,
                "temporary_username": temp_user,
                "sql_host": host,
                "expires_at": _iso(expires),
                "state": "pending",
                "created_at": _iso(now),
                "subject_id": claims.subject_id,
                "permission": claims.permission,
            }
            # Persist non-secret cleanup identity before SQL provisioning. If
            # this process dies after CREATE USER, the reaper still finds it.
            self._store.create_pending(lease)
            try:
                create_temporary = getattr(adapter, "create_signon_user", None)
                if not callable(create_temporary):
                    raise BrokerError("temporary_user_tls_policy_unavailable")
                create_temporary(temp_user, password)
                grant_method = ("set_signon_write_database_privileges"
                                if claims.permission == _WRITE_PERMISSION
                                else "set_signon_database_privileges")
                grant_temporary = getattr(adapter, grant_method, None)
                if not callable(grant_temporary):
                    raise BrokerError("temporary_sql_grant_provider_unavailable")
                grant_temporary(temp_user, database, privileges)
                self._store.activate(lease_id)
            except Exception:
                try:
                    adapter.revoke_temporary_user(temp_user)
                    self._store.set_state(lease_id, "failed")
                except Exception:
                    # Leave pending/revoking metadata for deterministic reaper.
                    pass
                raise
            audit_event = ("sql_manager.signon_issue_admin_write"
                           if claims.admin_scoped and claims.operation == "sql-write"
                           else "sql_manager.signon_issue_admin_read" if claims.admin_scoped
                           else "sql_manager.signon_issue_write"
                           if claims.permission == _WRITE_PERMISSION
                           else "sql_manager.signon_issue_read")
            try:
                self._emit(audit_event, "success", resource_id=claims.resource_id,
                           operation=claims.operation, permission=claims.permission,
                           required=True, operation_completed=True)
            except SqlAuditUnavailable:
                try:
                    adapter.revoke_temporary_user(temp_user)
                    self._store.set_state(lease_id, "revoked")
                except Exception:
                    try:
                        self._store.set_state(lease_id, "revoking")
                    except Exception:
                        pass
                raise BrokerError("audit_unavailable") from None
            # This response is only for the mTLS SignonScript peer. The plugin
            # never sends it to browser-facing code or logs it.
            return {"lease_id": lease_id, "username": temp_user, "password": password,
                    "host": config.host, "port": config.port, "server_id": server_id,
                    "database": database, "expires_at": lease["expires_at"]}
        except SqlAuditUnavailable:
            raise BrokerError("audit_unavailable") from None
        except BrokerError:
            self._emit("sql_manager.signon_issue", "denied")
            raise
        except (MariaDBError, PermissionError, ValueError, TypeError):
            self._emit("sql_manager.signon_issue", "failed")
            raise BrokerError("signon_denied") from None
        except Exception:
            self._emit("sql_manager.signon_issue", "failed")
            raise BrokerError("signon_unavailable") from None

    def revoke_session(self, session_ref: str) -> bool:
        if not isinstance(session_ref, str) or _OPAQUE.fullmatch(session_ref) is None:
            return False
        success = True
        for lease in self._store.active_for_session(session_ref):
            success = self._revoke(lease) and success
        return success

    def revoke_lease(self, lease_id: str) -> bool:
        if not isinstance(lease_id, str) or _LEASE_ID.fullmatch(lease_id) is None:
            return False
        lease = self._store.get(lease_id)
        return True if lease is None or lease["state"] == "revoked" else self._revoke(lease)

    def cleanup_expired(self, *, limit: int = 100) -> int:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("cleanup_limit_invalid")
        count = 0
        for lease in self._store.expired(_iso(self._clock().astimezone(timezone.utc)), limit):
            if self._revoke(lease):
                count += 1
        return count

    def list_principals(self, receipt: str) -> dict:
        """Return same-account SQL principals with effective grants on resource.

        This is called only by the phpMyAdmin SignonURL through mTLS. The
        subsequent credential POST carries a fresh Gateway receipt, so this
        read does not turn a receipt into a reusable authorization token.
        """
        if not isinstance(receipt, str) or _OPAQUE.fullmatch(receipt) is None:
            raise BrokerError("signon_denied")
        stage = "receipt_validation"
        try:
            stage = "gateway_redemption"
            raw_claims = self._redeem(receipt)
            stage = "claims_validation"
            # The Core starts the short claims lifetime when it redeems the
            # receipt, so measure it after the network round trip. Capturing
            # this timestamp before mTLS redemption can make a fresh five
            # second claim appear to be more than five seconds in the future
            # (and intermittently reject valid requests).
            now = self._clock().astimezone(timezone.utc)
            claims = SignonClaims.parse(raw_claims, now=now)
            stage = "resource_resolver"
            resource = self._database(claims.account_id, claims.resource_id, claims.service_id)
            stage = "resource_binding"
            if (not isinstance(resource, dict) or resource.get("account_id") != claims.account_id
                    or resource.get("resource_id") != claims.resource_id
                    or resource.get("service_id") != claims.service_id
                    or resource.get("resource_type") != "database"
                    or resource.get("status") != "active"):
                raise BrokerError("database_resource_not_authorized")
            stage = "database_mapping"
            database = validate_identifier(resource.get("database_name"), kind="database")
            server_id = resource.get("server_id")
            if not isinstance(server_id, str) or not server_id:
                raise BrokerError("database_resource_not_authorized")
            stage = "sql_provider"
            adapter = self._sql.for_server(claims.account_id, server_id)
            stage = "sql_server_binding"
            if getattr(getattr(adapter, "config", None), "server_id", server_id) != server_id:
                raise BrokerError("sql_server_not_authorized")
            if claims.admin_scoped:
                self._emit("sql_manager.signon_principals_admin", "succeeded")
                return {"database": database, "admin_scoped": True,
                        "principals": [{"username": _ADMIN_PRINCIPAL,
                                        "privileges": sorted(
                                            _ADMIN_PRIVILEGES_BY_OPERATION[claims.operation])}]}
            stage = "sql_user_listing"
            users = adapter.list_sql_users()
            prefix = getattr(getattr(adapter, "config", None), "sql_user_prefix", "")
            if not isinstance(prefix, str) or not prefix:
                raise BrokerError("sql_account_scope_invalid")
            result = []
            for row in users:
                stage = "sql_principal_validation"
                username = validate_identifier(row.get("username"), kind="user")
                if _is_reserved_temporary_principal(username, prefix):
                    continue
                stage = "sql_privilege_lookup"
                privileges = tuple(sorted(set(adapter.get_sql_user_privileges(
                    username, database)["privileges"]) &
                    _PRIVILEGES_BY_PERMISSION[claims.permission]))
                if privileges:
                    result.append({"username": username, "privileges": list(privileges)})
            self._emit("sql_manager.signon_principals", "succeeded")
            return {"database": database, "principals": result}
        except BrokerError as error:
            self._emit("sql_manager.signon_principals", "denied")
            _LOGGER.warning("event=sql_manager.signon_principals stage=%s code=%s",
                            stage, _safe_diagnostic_code(error))
            raise
        except Exception:
            self._emit("sql_manager.signon_principals", "failed")
            _LOGGER.warning("event=sql_manager.signon_principals stage=%s code=unexpected_failure",
                            stage)
            raise BrokerError("signon_unavailable") from None

    def _revoke(self, lease):
        success = False
        try:
            self._store.set_state(lease["lease_id"], "revoking")
            adapter = self._sql.for_server(lease["account_id"], lease["server_id"])
            adapter.revoke_temporary_user(lease["temporary_username"])
            self._store.set_state(lease["lease_id"], "revoked")
            success = True
        except Exception:
            success = False
        try:
            self._emit("sql_manager.signon_revoke", "revoked" if success else "pending",
                       resource_id=lease.get("resource_id"), operation="signon_revoke",
                       permission=lease.get("permission"), required=True,
                       operation_completed=success)
        except SqlAuditUnavailable:
            raise BrokerError("audit_unavailable") from None
        return success

    @staticmethod
    def _temporary_user(prefix):
        if not isinstance(prefix, str) or len(prefix) > 25:
            raise BrokerError("temporary_user_prefix_not_supported")
        suffix = "pma" + secrets.token_hex(10)
        value = prefix + suffix
        return validate_identifier(value, kind="user")


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
