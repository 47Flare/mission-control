"""Versioned host contract for per-request authorization of external gateways.

This extension is deliberately separate from Core API 1.1.0 and Resource
Registry v1. It contains no application-specific routes or data access. A host
composition supplies the live identity, membership, service, permission and
resource checks; gateways receive only a short-lived opaque session handle.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from typing import Callable, Mapping
from urllib.parse import unquote, urlsplit, urlunsplit

from flask import Flask, jsonify, request
from werkzeug.serving import make_server


APPLICATION_GATEWAY_AUTHORIZATION_VERSION = "1.2.0"
_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,127}$")
_OPAQUE = re.compile(r"^[A-Za-z0-9_-]{40,128}$")
_REQUEST_ID = re.compile(r"^[a-f0-9]{24}$")
_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


def _now():
    return datetime.now(timezone.utc)


def _iso(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _identifier(value, field):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"{field}_invalid")
    return value


def _origin(value):
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError("origin_invalid")
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise ValueError("origin_invalid")
    return f"https://{parsed.netloc.lower()}"


def _canonical_origin_for_diagnostics(value):
    """Return an origin-only safe display value and its URL-semantic form.

    Origin is untrusted input. Never put userinfo, paths, queries, fragments,
    or control characters in diagnostics. The canonical value is diagnostic
    only; authorization continues to use the configured allowlist rules.
    """
    if not isinstance(value, str):
        return "<invalid>", None
    if not value:
        return "<empty>", None
    if len(value) > 512 or any(ord(char) < 0x20 or ord(char) == 0x7f for char in value):
        return "<invalid>", None
    try:
        parsed = urlsplit(value)
        if parsed.username is not None or parsed.password is not None:
            return "<userinfo-redacted>", None
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return "<invalid>", None
    if not hostname or not parsed.scheme:
        return "<invalid>", None

    # The serialized Origin is scheme + authority only. Retain case and an
    # explicit port in the display so normalization differences are visible.
    authority = parsed.netloc
    if not authority or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,255}", authority):
        return "<invalid>", None
    display = f"{parsed.scheme}://{authority}"

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or parsed.path not in ("", "/") \
            or parsed.query or parsed.fragment:
        return display, None
    normalized_host = hostname.lower()
    if ":" in normalized_host and not normalized_host.startswith("["):
        normalized_host = f"[{normalized_host}]"
    default_port = 443 if scheme == "https" else 80
    normalized = f"{scheme}://{normalized_host}"
    if port is not None and port != default_port:
        normalized += f":{port}"
    return display, normalized


def _origin_diagnostic(values, allowed_origins):
    """Classify Origin for logs without changing the fail-closed decision."""
    if not values:
        return "missing", "<missing>", False
    if len(values) != 1:
        return "duplicate", "<multiple-redacted>", False
    raw = values[0]
    # Browsers use the literal opaque origin for sandboxed documents. It is
    # useful to distinguish from a missing header and contains no authority.
    if raw == "null":
        return "opaque", "null", False
    display, normalized = _canonical_origin_for_diagnostics(raw)
    if raw == "":
        return "empty", display, False
    if normalized is None:
        return "invalid", display, False
    if raw in allowed_origins:
        return "exact", display, True
    allowed_normalized = set()
    for configured in allowed_origins:
        _display, configured_normalized = _canonical_origin_for_diagnostics(configured)
        if configured_normalized is not None:
            allowed_normalized.add(configured_normalized)
    if normalized in allowed_normalized:
        return "normalization_divergence", display, False
    return "different", display, False


@dataclass(frozen=True)
class GatewayTargetPolicy:
    gateway_id: str
    target_id: str
    plugin_id: str
    service_key: str
    permission: str
    resource_type: str
    allowed_origins: tuple[str, ...]
    launch_origins: tuple[str, ...]
    gateway_path: str = ""
    methods: tuple[str, ...] = ("GET", "HEAD", "POST")
    session_ttl_seconds: int = 900
    request_skew_seconds: int = 30
    broker_id: str | None = None
    # Additional browser permissions plus an explicit Superadmin operation.
    # Core validates client grants and scoped admin grants separately.
    admin_operation: str | None = None
    required_permissions: tuple[str, ...] = ()

    def __post_init__(self):
        for field in ("gateway_id", "target_id", "plugin_id", "service_key",
                      "resource_type"):
            _identifier(getattr(self, field), field)
        if self.broker_id is not None:
            _identifier(self.broker_id, "broker_id")
        if self.admin_operation is not None and not re.fullmatch(
                r"[a-z][a-z0-9_.-]{0,63}", self.admin_operation):
            raise ValueError("gateway_admin_operation_invalid")
        if not isinstance(self.permission, str) or not re.fullmatch(
                r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*", self.permission):
            raise ValueError("permission_invalid")

        if (not isinstance(self.allowed_origins, tuple) or not self.allowed_origins
                or len(set(self.allowed_origins)) != len(self.allowed_origins)):
            raise ValueError("gateway_origins_invalid")
        object.__setattr__(self, "allowed_origins",
                           tuple(_origin(item) for item in self.allowed_origins))
        if (not isinstance(self.launch_origins, tuple) or not self.launch_origins
                or len(set(self.launch_origins)) != len(self.launch_origins)):
            raise ValueError("gateway_launch_origins_invalid")
        object.__setattr__(self, "launch_origins",
                           tuple(_origin(item) for item in self.launch_origins))
        if (not isinstance(self.gateway_path, str) or len(self.gateway_path) > 256
                or self.gateway_path and not re.fullmatch(
                    r"/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", self.gateway_path)):
            raise ValueError("gateway_path_invalid")
        if (not isinstance(self.methods, tuple) or not self.methods
                or any(method not in _METHODS for method in self.methods)):
            raise ValueError("gateway_methods_invalid")
        if (not isinstance(self.required_permissions, tuple)
                or any(not isinstance(item, str) or not re.fullmatch(
                    r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*", item)
                       for item in self.required_permissions)
                or len(set(self.required_permissions)) != len(self.required_permissions)):
            raise ValueError("gateway_required_permissions_invalid")
        required_permissions = self.required_permissions or (self.permission,)
        if self.permission not in required_permissions:
            raise ValueError("gateway_required_permissions_invalid")
        object.__setattr__(self, "required_permissions", required_permissions)
        if type(self.session_ttl_seconds) is not int or not 30 <= self.session_ttl_seconds <= 3600:
            raise ValueError("gateway_session_ttl_invalid")
        if type(self.request_skew_seconds) is not int or not 5 <= self.request_skew_seconds <= 120:
            raise ValueError("gateway_request_skew_invalid")


@dataclass(frozen=True)
class GatewaySessionContext:
    """The host creates this only from a currently authenticated Core session."""
    subject_id: str
    session_binding: str
    account_id: str
    session_version: int
    resource_id: str
    role: str = "client"
    admin_authorization_ref: str | None = None
    admin_operation: str | None = None


@dataclass(frozen=True)
class GatewayAuthorizationRequest:
    gateway_id: str
    request_id: str
    timestamp: int
    session_handle: str
    target_id: str
    method: str
    path: str
    origin: str
    resource_id: str | None = None


@dataclass(frozen=True)
class GatewayAuthorizationResult:
    allowed: bool
    status: int
    reason: str
    account_id: str | None = None
    subject_id: str | None = None
    resource_id: str | None = None
    permission: str | None = None
    service_id: str | None = None
    broker_receipt: str | None = None


class GatewayContractError(RuntimeError):
    """A fail-closed gateway contract rejection."""


class GatewayAuthorizationHost:
    """Core-owned session and replay ledger with live checks on every request.

    Callbacks must consult the canonical Core stores. In particular, the
    `identity_is_live` callback checks the current account status and
    session_version; `authorize` and `resource_is_live` re-read current grants
    and Resource Registry state. No decision is cached.
    """

    def __init__(self, database_path, *, policies: tuple[GatewayTargetPolicy, ...],
                 certificate_gateway_ids: Mapping[str, str], identity_is_live: Callable,
                 membership_is_live: Callable, resolve_service_id: Callable,
                 service_is_live: Callable,
                 plugin_is_live: Callable, authorize: Callable,
                 resource_is_live: Callable, audit: Callable | None = None,
                 certificate_broker_ids: Mapping[str, str] | None = None,
                 broker_lease_revoker: Callable | None = None,
                 admin_resource_authorization_is_live: Callable | None = None,
                 admin_resource_authorization_revoke_binding: Callable | None = None,
                 clock: Callable = _now):
        self.path = Path(database_path)
        self.policies = {(p.gateway_id, p.target_id): p for p in policies}
        self.certificates = dict(certificate_gateway_ids)
        self.broker_certificates = dict(certificate_broker_ids or {})
        self.broker_lease_revoker = broker_lease_revoker
        self.admin_resource_authorization_is_live = admin_resource_authorization_is_live
        self.admin_resource_authorization_revoke_binding = (
            admin_resource_authorization_revoke_binding)
        if len(self.policies) != len(policies) or not self.policies:
            raise ValueError("gateway_policies_invalid")
        if any(not re.fullmatch(r"[0-9a-f]{64}", fp) for fp in self.certificates):
            raise ValueError("gateway_certificate_fingerprint_invalid")
        if any(not re.fullmatch(r"[0-9a-f]{64}", fp)
               for fp in self.broker_certificates):
            raise ValueError("gateway_broker_certificate_fingerprint_invalid")
        if set(self.certificates) & set(self.broker_certificates):
            raise ValueError("gateway_certificate_role_collision")
        if any(policy.broker_id is not None
               and policy.broker_id not in set(self.broker_certificates.values())
               for policy in policies):
            raise ValueError("gateway_broker_not_approved")
        if any(policy.broker_id is not None for policy in policies) and not callable(
                self.broker_lease_revoker):
            raise ValueError("gateway_broker_revocation_required")
        if any(policy.admin_operation is not None for policy in policies) and not callable(
                self.admin_resource_authorization_is_live):
            raise ValueError("gateway_admin_authorization_required")
        callbacks = (identity_is_live, membership_is_live, resolve_service_id, service_is_live,
                     plugin_is_live, authorize, resource_is_live)
        if any(not callable(item) for item in callbacks):
            raise ValueError("gateway_live_authority_required")
        self.identity_is_live = identity_is_live
        self.membership_is_live = membership_is_live
        self.resolve_service_id = resolve_service_id
        self.service_is_live = service_is_live
        self.plugin_is_live = plugin_is_live
        self.authorize_callback = authorize
        self.resource_is_live = resource_is_live
        self.audit_callback = audit or (lambda *_args: None)
        self.clock = clock
        self.initialize()

    def _connect(self):
        if self.path.is_symlink():
            raise GatewayContractError("gateway_store_invalid")
        if self.path.exists() and os.name != "nt":
            mode = stat.S_IMODE(self.path.stat().st_mode)
            if mode & 0o077 or (hasattr(os, "geteuid") and self.path.stat().st_uid != os.geteuid()):
                raise GatewayContractError("gateway_store_permissions_invalid")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        old_umask = os.umask(0o077)
        try:
            db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        finally:
            os.umask(old_umask)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def initialize(self):
        db = self._connect()
        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS gateway_sessions (
                    handle_hash TEXT PRIMARY KEY, gateway_id TEXT NOT NULL,
                    target_id TEXT NOT NULL, subject_id TEXT NOT NULL,
                    session_binding TEXT NOT NULL, session_version INTEGER NOT NULL,
                    account_id TEXT NOT NULL, resource_id TEXT NOT NULL, role TEXT NOT NULL,
                    expires_at TEXT NOT NULL, revoked_at TEXT
                );
                CREATE TABLE IF NOT EXISTS gateway_active_bindings (
                    session_binding TEXT PRIMARY KEY, subject_id TEXT NOT NULL,
                    role TEXT NOT NULL, session_version INTEGER NOT NULL, account_id TEXT,
                    activated_at TEXT NOT NULL, revoked_at TEXT
                );
                CREATE TABLE IF NOT EXISTS gateway_handoffs (
                    code_hash TEXT PRIMARY KEY, gateway_id TEXT NOT NULL,
                    target_id TEXT NOT NULL, subject_id TEXT NOT NULL,
                    session_binding TEXT NOT NULL, session_version INTEGER NOT NULL,
                    account_id TEXT NOT NULL, resource_id TEXT NOT NULL, role TEXT NOT NULL,
                    origin TEXT NOT NULL, expires_at TEXT NOT NULL, redeemed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS gateway_sessions_binding
                    ON gateway_sessions(session_binding, revoked_at);
                CREATE TABLE IF NOT EXISTS gateway_request_nonces (
                    gateway_id TEXT NOT NULL, request_id TEXT NOT NULL,
                    accepted_at TEXT NOT NULL, PRIMARY KEY(gateway_id, request_id)
                );
                CREATE TABLE IF NOT EXISTS gateway_auth_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TEXT NOT NULL,
                    gateway_id TEXT NOT NULL, target_id TEXT NOT NULL,
                    subject_hash TEXT, account_hash TEXT, result TEXT NOT NULL,
                    reason TEXT NOT NULL, method TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gateway_broker_receipts (
                    receipt_hash TEXT PRIMARY KEY, broker_id TEXT NOT NULL,
                    gateway_id TEXT NOT NULL, target_id TEXT NOT NULL,
                    gateway_handle_hash TEXT NOT NULL,
                    subject_id TEXT NOT NULL, session_binding TEXT NOT NULL,
                    session_version INTEGER NOT NULL, session_ref TEXT NOT NULL,
                    account_id TEXT NOT NULL, service_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL, permission TEXT NOT NULL,
                    expires_at TEXT NOT NULL, redeemed_at TEXT,
                    role TEXT NOT NULL DEFAULT 'client',
                    admin_authorization_ref TEXT, admin_operation TEXT,
                    request_method TEXT NOT NULL DEFAULT 'GET'
                );
                CREATE TABLE IF NOT EXISTS gateway_session_refs (
                    handle_hash TEXT PRIMARY KEY, session_ref TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS gateway_admin_handoffs (
                    code_hash TEXT PRIMARY KEY, authorization_ref TEXT NOT NULL,
                    operation TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gateway_admin_sessions (
                    handle_hash TEXT PRIMARY KEY, authorization_ref TEXT NOT NULL,
                    operation TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gateway_broker_revocations (
                    broker_id TEXT NOT NULL, session_ref TEXT NOT NULL,
                    reason TEXT NOT NULL, created_at TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, completed_at TEXT,
                    PRIMARY KEY(broker_id,session_ref)
                );
            """)
            receipt_columns = {row[1] for row in db.execute("PRAGMA table_info(gateway_broker_receipts)")}
            if "gateway_handle_hash" not in receipt_columns:
                db.execute("ALTER TABLE gateway_broker_receipts ADD COLUMN gateway_handle_hash TEXT")
            for column, declaration in (
                    ("role", "TEXT NOT NULL DEFAULT 'client'"),
                    ("admin_authorization_ref", "TEXT"),
                    ("admin_operation", "TEXT"),
                    ("request_method", "TEXT NOT NULL DEFAULT 'GET'")):
                if column not in receipt_columns:
                    db.execute(f"ALTER TABLE gateway_broker_receipts ADD COLUMN {column} {declaration}")
            db.execute("CREATE INDEX IF NOT EXISTS gateway_broker_receipts_expiry "
                       "ON gateway_broker_receipts(expires_at,redeemed_at)")
            db.execute("DELETE FROM gateway_session_refs WHERE NOT EXISTS "
                       "(SELECT 1 FROM gateway_sessions WHERE gateway_sessions.handle_hash="
                       "gateway_session_refs.handle_hash)")
            now = _iso(self.clock())
            db.execute("DELETE FROM gateway_admin_handoffs WHERE NOT EXISTS "
                       "(SELECT 1 FROM gateway_handoffs h WHERE "
                       "h.code_hash=gateway_admin_handoffs.code_hash "
                       "AND h.redeemed_at IS NULL AND h.expires_at>?)", (now,))
            db.execute("DELETE FROM gateway_admin_sessions WHERE NOT EXISTS "
                       "(SELECT 1 FROM gateway_sessions s WHERE "
                       "s.handle_hash=gateway_admin_sessions.handle_hash "
                       "AND s.revoked_at IS NULL AND s.expires_at>?)", (now,))
            columns = {row[1] for row in db.execute("PRAGMA table_info(gateway_active_bindings)")}
            if "account_id" not in columns:
                db.execute("ALTER TABLE gateway_active_bindings ADD COLUMN account_id TEXT")
        finally:
            db.close()
        if os.name != "nt":
            os.chmod(self.path, 0o600)

    @staticmethod
    def _handle_hash(handle):
        return hashlib.sha256(handle.encode("ascii")).hexdigest()

    def create_handoff(self, *, gateway_id: str, target_id: str,
                       context: GatewaySessionContext, origin: str):
        """Create a one-use browser POST handoff from an authenticated Core route."""
        policy = self.policies.get((gateway_id, target_id))
        try:
            clean_origin = _origin(origin)
            if (policy is None or clean_origin not in policy.allowed_origins
                    or not isinstance(context, GatewaySessionContext)
                    or not context.subject_id or not context.session_binding
                    or not context.account_id or type(context.session_version) is not int
                    or context.session_version < 1 or not context.resource_id):
                raise GatewayContractError("handoff_denied")
            if self._live_context(context, policy, context.resource_id,
                                  method=None) is None:
                raise GatewayContractError("handoff_denied")
        except Exception:
            self._audit(gateway_id, target_id, None, None, "denied", "handoff_denied", "POST")
            raise GatewayContractError("handoff_denied")
        code = secrets.token_urlsafe(40)
        expires = self.clock() + timedelta(seconds=60)
        db = self._connect()
        try:
            code_hash = self._handle_hash(code)
            db.execute("INSERT INTO gateway_handoffs VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                       (code_hash, gateway_id, target_id,
                        context.subject_id, context.session_binding,
                        context.session_version, context.account_id, context.resource_id, context.role,
                        clean_origin, _iso(expires)))
            if context.role == "superadmin":
                db.execute("INSERT INTO gateway_admin_handoffs VALUES(?,?,?)",
                           (code_hash, context.admin_authorization_ref,
                            context.admin_operation))
        finally:
            db.close()
        self._audit(gateway_id, target_id, context.subject_id, context.account_id,
                    "allowed", "handoff_created", "POST")
        return {"code": code, "expires_at": _iso(expires), "origin": clean_origin}

    def exchange_handoff(self, *, peer_certificate_sha256: str, target_id: str,
                         code: str, origin: str, diagnostic_id: str = "unavailable"):
        """Redeem one-time launch code; the opaque handle is server-only thereafter."""
        gateway_id = self.certificates.get(peer_certificate_sha256)
        policy = self.policies.get((gateway_id, target_id)) if gateway_id else None
        stage = "request_validation"
        try:
            clean_origin = _origin(origin)
            if gateway_id is None:
                stage = "gateway_certificate_not_approved"
            elif policy is None:
                stage = "target_policy_missing"
            elif clean_origin not in policy.allowed_origins:
                stage = "origin_not_allowed"
            elif not isinstance(code, str) or not _OPAQUE.fullmatch(code):
                stage = "code_format_invalid"
            if (policy is None or clean_origin not in policy.allowed_origins
                    or not isinstance(code, str) or not _OPAQUE.fullmatch(code)):
                raise GatewayContractError("handoff_invalid")
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                stage = "handoff_missing_or_consumed"
                row = db.execute("SELECT * FROM gateway_handoffs WHERE code_hash=? AND gateway_id=? "
                                 "AND target_id=? AND origin=? AND redeemed_at IS NULL",
                                 (self._handle_hash(code), gateway_id, target_id, clean_origin)).fetchone()
                if row is not None and row["expires_at"] <= _iso(self.clock()):
                    stage = "handoff_expired"
                if row is None or row["expires_at"] <= _iso(self.clock()):
                    db.rollback()
                    raise GatewayContractError("handoff_invalid")
                db.execute("UPDATE gateway_handoffs SET redeemed_at=? WHERE code_hash=? AND redeemed_at IS NULL",
                           (_iso(self.clock()), self._handle_hash(code)))
                admin_scope = db.execute(
                    "SELECT authorization_ref,operation FROM gateway_admin_handoffs "
                    "WHERE code_hash=?", (self._handle_hash(code),)).fetchone()
                context = GatewaySessionContext(row["subject_id"], row["session_binding"],
                                                row["account_id"], row["session_version"],
                                                row["resource_id"], row["role"],
                                                admin_scope["authorization_ref"] if admin_scope else None,
                                                admin_scope["operation"] if admin_scope else None)
                stage = "live_context_rejected"
                if self._live_context(context, policy, context.resource_id,
                                      diagnostic_id=diagnostic_id, method=None) is None:
                    db.rollback()
                    raise GatewayContractError("handoff_invalid")
                handle = secrets.token_urlsafe(48)
                session_ref = secrets.token_urlsafe(32)
                expires = self.clock() + timedelta(seconds=policy.session_ttl_seconds)
                db.execute("INSERT INTO gateway_sessions "
                           "(handle_hash,gateway_id,target_id,subject_id,session_binding,"
                           "session_version,account_id,resource_id,role,expires_at,revoked_at) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                           (self._handle_hash(handle), gateway_id, target_id,
                            context.subject_id, context.session_binding,
                            context.session_version, context.account_id, context.resource_id, context.role,
                            _iso(expires)))
                if context.role == "superadmin":
                    db.execute("INSERT INTO gateway_admin_sessions VALUES(?,?,?)",
                               (self._handle_hash(handle), context.admin_authorization_ref,
                                context.admin_operation))
                db.execute("DELETE FROM gateway_admin_handoffs WHERE code_hash=?",
                           (self._handle_hash(code),))
                if policy.broker_id is not None:
                    db.execute("INSERT INTO gateway_session_refs(handle_hash,session_ref) VALUES(?,?)",
                               (self._handle_hash(handle), session_ref))
                db.commit()
            finally:
                db.close()
        except Exception as exc:
            logging.getLogger("47flare.gateway.exchange").warning(
                "gateway_exchange_detail request_id=%s stage=%s exception_type=%s",
                diagnostic_id if _REQUEST_ID.fullmatch(diagnostic_id) else "unavailable",
                stage, type(exc).__name__)
            self._audit(gateway_id or "unknown", target_id, None, None,
                        "denied", "handoff_invalid", "POST")
            if isinstance(exc, GatewayContractError):
                raise
            raise GatewayContractError("handoff_invalid") from exc
        self._audit(gateway_id, target_id, context.subject_id, context.account_id,
                    "allowed", "handoff_redeemed", "POST")
        return {"session_handle": handle, "expires_at": _iso(expires),
                "authorization_version": APPLICATION_GATEWAY_AUTHORIZATION_VERSION}

    def authorize(self, *, peer_certificate_sha256: str,
                  request_: GatewayAuthorizationRequest):
        gateway_id = self.certificates.get(peer_certificate_sha256)
        policy = self.policies.get((gateway_id, request_.target_id)) if gateway_id else None
        reason = "authorization_denied"
        account_id = subject_id = None
        row = None
        try:
            if (policy is None or gateway_id != request_.gateway_id
                    or request_.method not in policy.methods
                    or type(request_.timestamp) is not int
                    or abs(int(self.clock().timestamp()) - request_.timestamp) > policy.request_skew_seconds
                    or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", request_.request_id)
                    or not _OPAQUE.fullmatch(request_.session_handle)
                    or not self._safe_path(request_.path)
                    or _origin(request_.origin) not in policy.allowed_origins):
                reason = "request_invalid"
                raise GatewayContractError(reason)
            # Reserve request IDs atomically before any authorization work. A
            # replay never reaches the protected application.
            db = self._connect()
            try:
                # Any nonce older than this is outside the maximum accepted
                # timestamp skew, so pruning cannot reopen a valid replay.
                db.execute("DELETE FROM gateway_request_nonces WHERE accepted_at<?",
                           (_iso(self.clock() - timedelta(minutes=5)),))
                db.execute("INSERT INTO gateway_request_nonces VALUES(?,?,?)",
                           (gateway_id, request_.request_id, _iso(self.clock())))
                row = db.execute("SELECT * FROM gateway_sessions WHERE handle_hash=? AND gateway_id=? "
                                 "AND target_id=? AND revoked_at IS NULL",
                                 (self._handle_hash(request_.session_handle), gateway_id,
                                  request_.target_id)).fetchone()
                admin_scope = (db.execute(
                    "SELECT authorization_ref,operation FROM gateway_admin_sessions "
                    "WHERE handle_hash=?", (self._handle_hash(request_.session_handle),)).fetchone()
                    if row is not None else None)
            except sqlite3.IntegrityError as exc:
                reason = "replay"
                raise GatewayContractError(reason) from exc
            finally:
                db.close()
            if row is None or row["expires_at"] <= _iso(self.clock()):
                reason = "session_expired"
                raise GatewayContractError(reason)
            account_id, subject_id = row["account_id"], row["subject_id"]
            context = GatewaySessionContext(subject_id, row["session_binding"], account_id,
                                            row["session_version"], row["resource_id"], row["role"],
                                            admin_scope["authorization_ref"] if admin_scope else None,
                                            admin_scope["operation"] if admin_scope else None)
            if request_.resource_id is not None and request_.resource_id != context.resource_id:
                reason = "authorization_revoked"
                raise GatewayContractError(reason)
            service_id = self._live_context(context, policy, context.resource_id,
                                            method=request_.method)
            if service_id is None:
                reason = "authorization_revoked"
                raise GatewayContractError(reason)
            session_ref = self._session_ref(self._handle_hash(request_.session_handle),
                                            create=policy.broker_id is not None)
            receipt = self._create_broker_receipt(
                policy, gateway_id, context, session_ref, service_id,
                request_.session_handle, request_method=request_.method)
            reason = "authorized"
            self._audit(gateway_id, request_.target_id, subject_id, account_id,
                        "allowed", reason, request_.method)
            return GatewayAuthorizationResult(True, 200, reason, account_id, subject_id,
                                              context.resource_id, policy.permission,
                                              service_id, receipt)
        except Exception:
            if (row is not None and policy is not None and policy.broker_id is not None):
                session_ref = self._session_ref(self._handle_hash(request_.session_handle), create=True)
                self._notify_broker_revocation(policy.broker_id, session_ref, reason)
            if gateway_id:
                self._audit(gateway_id, request_.target_id, subject_id, account_id,
                            "denied", reason, getattr(request_, "method", "UNKNOWN"))
            return GatewayAuthorizationResult(False, 403, reason)

    def _live_context(self, context, policy, resource_id, *, diagnostic_id=None, method=None):
        # Every callback is deliberately called per exchange/request. Any
        # exception is converted by callers to a denial.
        def denied(stage):
            if diagnostic_id is not None:
                logging.getLogger("47flare.gateway.exchange").warning(
                    "gateway_exchange_context request_id=%s stage=%s",
                    diagnostic_id if _REQUEST_ID.fullmatch(diagnostic_id) else "unavailable", stage)
            return None
        if context.role not in ("client", "superadmin"):
            return denied("role_invalid")
        db = self._connect()
        try:
            binding = db.execute("SELECT subject_id,role,session_version,account_id,revoked_at "
                                 "FROM gateway_active_bindings WHERE session_binding=?",
                                 (context.session_binding,)).fetchone()
        finally:
            db.close()
        if (binding is None or binding["revoked_at"] is not None
                or binding["subject_id"] != context.subject_id
                or binding["role"] != context.role
                or binding["session_version"] != context.session_version
                # Client sessions are bound to the selected account. A
                # Superadmin session is identity-bound; its selected customer
                # account is instead bound by the short-lived resource
                # authorization below. Older and current Superadmin bindings
                # therefore legitimately have account_id=None. If an admin
                # binding is explicitly account-bound, it must still match.
                or (context.role == "client"
                    and binding["account_id"] != context.account_id)
                or (context.role == "superadmin"
                    and binding["account_id"] not in (None, context.account_id))):
            return denied("binding_inactive_or_mismatch")
        if self.identity_is_live(context.subject_id, context.session_version,
                                 context.session_binding, context.role) is not True:
            return denied("identity_inactive")
        if self.membership_is_live(context.subject_id, context.account_id,
                                   context.role) is not True:
            return denied("membership_inactive")
        service_id = self.resolve_service_id(context.account_id, policy.plugin_id,
                                             policy.service_key)
        if not isinstance(service_id, str) or not service_id:
            return denied("service_resolution_failed")
        if self.service_is_live(context.account_id, service_id,
                                policy.plugin_id) is not True:
            return denied("service_inactive")
        if self.plugin_is_live(policy.plugin_id) is not True:
            return denied("plugin_inactive")
        if context.role == "superadmin":
            if (not context.admin_authorization_ref
                    or context.admin_operation != policy.admin_operation
                    or policy.admin_operation is None
                    or not callable(self.admin_resource_authorization_is_live)):
                return denied("admin_authorization_missing")
            admin_context = {
                "subject_id": context.subject_id,
                "session_binding": context.session_binding,
                "session_version": context.session_version,
                "account_id": context.account_id,
                "resource_id": resource_id,
                "role": context.role,
            }
            if self.admin_resource_authorization_is_live(
                    authorization_ref=context.admin_authorization_ref,
                    context=admin_context, policy=policy,
                    request_method=method) is not True:
                return denied("admin_authorization_rejected")
        else:
            for permission in policy.required_permissions:
                if self.authorize_callback(context.subject_id, context.role,
                                           context.account_id, permission,
                                           resource_id) is not True:
                    return denied("permission_denied")
        if resource_id is not None and self.resource_is_live(
                context.account_id, policy.plugin_id, service_id,
                # The registry stores the resolved association ID, not the
                # declarative service key in the plugin manifest.
                policy.resource_type, resource_id) is not True:
            return denied("resource_inactive_or_mismatch")
        return service_id

    def _session_ref(self, handle_hash, *, create=False):
        db = self._connect()
        try:
            if create:
                db.execute("INSERT OR IGNORE INTO gateway_session_refs(handle_hash,session_ref) "
                           "VALUES(?,?)", (handle_hash, secrets.token_urlsafe(32)))
            row = db.execute("SELECT session_ref FROM gateway_session_refs WHERE handle_hash=?",
                             (handle_hash,)).fetchone()
            return row["session_ref"] if row is not None else None
        finally:
            db.close()

    def _create_broker_receipt(self, policy, gateway_id, context, session_ref,
                               service_id, session_handle, *, request_method="GET"):
        if (policy.broker_id is None or not session_ref
                or context.role not in ("client", "superadmin")
                or (context.role == "superadmin" and not context.admin_authorization_ref)):
            return None
        receipt = secrets.token_urlsafe(40)
        expires = self.clock() + timedelta(seconds=15)
        db = self._connect()
        try:
            db.execute("DELETE FROM gateway_broker_receipts WHERE expires_at<? OR redeemed_at IS NOT NULL",
                       (_iso(self.clock()),))
            db.execute("INSERT INTO gateway_broker_receipts "
                       "(receipt_hash,broker_id,gateway_id,target_id,gateway_handle_hash,"
                       "subject_id,session_binding,"
                       "session_version,session_ref,account_id,service_id,resource_id,permission,"
                       "expires_at,redeemed_at,role,admin_authorization_ref,admin_operation,"
                       "request_method) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?,?,?,?)",
                       (self._handle_hash(receipt), policy.broker_id, gateway_id, policy.target_id,
                        self._handle_hash(session_handle), context.subject_id,
                        context.session_binding, context.session_version,
                        session_ref, context.account_id, service_id, context.resource_id,
                        policy.permission, _iso(expires), context.role,
                        context.admin_authorization_ref, context.admin_operation,
                        request_method))
        finally:
            db.close()
        return receipt

    def redeem_broker_receipt(self, *, peer_certificate_sha256: str, receipt: str):
        """Redeem a 15-second, one-use authorization receipt over mTLS.

        This endpoint is for the host-approved application broker only. It
        returns claims, never database credentials or Core session handles.
        """
        broker_id = self.broker_certificates.get(peer_certificate_sha256)
        if broker_id is None or not isinstance(receipt, str) or not _OPAQUE.fullmatch(receipt):
            raise GatewayContractError("broker_receipt_denied")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM gateway_broker_receipts WHERE receipt_hash=? "
                             "AND broker_id=? AND redeemed_at IS NULL",
                             (self._handle_hash(receipt), broker_id)).fetchone()
            if row is None or row["expires_at"] <= _iso(self.clock()):
                db.rollback()
                raise GatewayContractError("broker_receipt_denied")
            gateway_session = db.execute("SELECT gateway_sessions.revoked_at,"
                                         "gateway_sessions.expires_at,gateway_session_refs.session_ref "
                                         "FROM gateway_sessions LEFT JOIN gateway_session_refs USING(handle_hash) "
                                         "WHERE gateway_sessions.handle_hash=? "
                                         "AND gateway_sessions.gateway_id=? AND gateway_sessions.target_id=?",
                                         (row["gateway_handle_hash"], row["gateway_id"],
                                          row["target_id"])).fetchone()
            if (gateway_session is None or gateway_session["revoked_at"] is not None
                    or gateway_session["expires_at"] <= _iso(self.clock())
                    or gateway_session["session_ref"] != row["session_ref"]):
                db.execute("UPDATE gateway_broker_receipts SET redeemed_at=? WHERE receipt_hash=?",
                           (_iso(self.clock()), self._handle_hash(receipt)))
                db.commit()
                self._notify_broker_revocation(broker_id, row["session_ref"],
                                               "session_expired")
                raise GatewayContractError("broker_receipt_denied")
            policy = self.policies.get((row["gateway_id"], row["target_id"]))
            context = GatewaySessionContext(row["subject_id"], row["session_binding"],
                                            row["account_id"], row["session_version"],
                                            row["resource_id"], row["role"],
                                            row["admin_authorization_ref"],
                                            row["admin_operation"])
            if (policy is None or policy.broker_id != broker_id
                    or self._live_context(context, policy, row["resource_id"],
                                          method=row["request_method"]) is None
                    or self.resolve_service_id(row["account_id"], policy.plugin_id,
                                               policy.service_key) != row["service_id"]):
                db.execute("UPDATE gateway_broker_receipts SET redeemed_at=? WHERE receipt_hash=?",
                           (_iso(self.clock()), self._handle_hash(receipt)))
                db.commit()
                self._notify_broker_revocation(broker_id, row["session_ref"],
                                               "receipt_authorization_revoked")
                raise GatewayContractError("broker_receipt_denied")
            changed = db.execute("UPDATE gateway_broker_receipts SET redeemed_at=? "
                                 "WHERE receipt_hash=? AND redeemed_at IS NULL",
                                 (_iso(self.clock()), self._handle_hash(receipt))).rowcount
            if changed != 1:
                db.rollback()
                raise GatewayContractError("broker_receipt_denied")
            db.commit()
            claims = {"broker_id": broker_id, "gateway_id": row["gateway_id"],
                    "target_id": row["target_id"], "plugin_id": policy.plugin_id,
                    "service_key": policy.service_key, "service_id": row["service_id"],
                    "subject_id": row["subject_id"], "account_id": row["account_id"],
                    "resource_id": row["resource_id"], "resource_type": policy.resource_type,
                    "permission": row["permission"], "gateway_session_ref": row["session_ref"],
                    "broker_claims_expires_at": _iso(self.clock() + timedelta(seconds=5)),
                    "gateway_session_expires_at": gateway_session["expires_at"]}
            if row["role"] == "superadmin":
                claims.update({"actor_role": "superadmin",
                               "authorization_mode": "admin_scoped",
                               "operation": row["admin_operation"]})
            return claims
        finally:
            db.close()

    @staticmethod
    def _safe_path(path):
        if (not isinstance(path, str) or len(path) > 4096 or not path.startswith("/")
                or path.startswith("//") or "\\" in path or "\x00" in path):
            return False
        decoded = path
        for _ in range(4):
            next_value = unquote(decoded, errors="strict")
            if next_value == decoded:
                break
            decoded = next_value
        return (not decoded.startswith("//") and "\\" not in decoded
                and "\x00" not in decoded
                and not any(part in (".", "..") for part in decoded.split("/")))

    def revoke_binding(self, session_binding: str):
        """Invalidate all gateway handles for a Core session at logout/switch."""
        if not isinstance(session_binding, str) or not session_binding:
            return 0
        db = self._connect()
        try:
            now = _iso(self.clock())
            refs = db.execute("SELECT DISTINCT gateway_session_refs.session_ref, "
                              "gateway_sessions.target_id,gateway_sessions.gateway_id "
                              "FROM gateway_sessions JOIN gateway_session_refs USING(handle_hash) "
                              "WHERE session_binding=? AND revoked_at IS NULL",
                              (session_binding,)).fetchall()
            db.execute("UPDATE gateway_active_bindings SET revoked_at=? WHERE session_binding=? "
                       "AND revoked_at IS NULL", (now, session_binding))
            db.execute("UPDATE gateway_broker_receipts SET redeemed_at=? WHERE session_binding=? "
                       "AND redeemed_at IS NULL", (now, session_binding))
            count = db.execute("UPDATE gateway_sessions SET revoked_at=? WHERE session_binding=? "
                               "AND revoked_at IS NULL", (now, session_binding)).rowcount
        finally:
            db.close()
        self._revoke_broker_refs(refs, "core_session_revoked")
        if callable(self.admin_resource_authorization_revoke_binding):
            self.admin_resource_authorization_revoke_binding(
                session_binding, "core_session_revoked")
        return count

    def activate_binding(self, *, session_binding: str, subject_id: str, role: str,
                         session_version: int, account_id: str | None = None):
        """Register a host-authenticated browser session for introspection."""
        if (not isinstance(session_binding, str) or not session_binding
                or not isinstance(subject_id, str) or not subject_id
                or role not in ("client", "superadmin")
                or type(session_version) is not int or session_version < 1):
            raise ValueError("gateway_binding_invalid")
        db = self._connect()
        try:
            db.execute("INSERT INTO gateway_active_bindings(session_binding,subject_id,role,session_version,account_id,activated_at,revoked_at) "
                       "VALUES(?,?,?,?,?,?,NULL) "
                       "ON CONFLICT(session_binding) DO UPDATE SET subject_id=excluded.subject_id,"
                       "role=excluded.role,session_version=excluded.session_version,"
                       "account_id=excluded.account_id,"
                       "activated_at=excluded.activated_at,revoked_at=NULL",
                       (session_binding, subject_id, role, session_version,
                        account_id, _iso(self.clock())))
        finally:
            db.close()

    def change_binding_account(self, session_binding: str, account_id: str):
        """Bind a logged-in Core session to its currently selected account."""
        if not session_binding or not account_id:
            raise ValueError("gateway_binding_context_invalid")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT account_id,revoked_at FROM gateway_active_bindings "
                             "WHERE session_binding=?", (session_binding,)).fetchone()
            if row is None or row["revoked_at"] is not None:
                db.rollback()
                raise GatewayContractError("gateway_binding_inactive")
            if row["account_id"] != account_id:
                now = _iso(self.clock())
                refs = db.execute("SELECT DISTINCT gateway_session_refs.session_ref,"
                                  "gateway_sessions.target_id,gateway_sessions.gateway_id "
                                  "FROM gateway_sessions JOIN gateway_session_refs USING(handle_hash) "
                                  "WHERE session_binding=? AND revoked_at IS NULL",
                                  (session_binding,)).fetchall()
                db.execute("UPDATE gateway_broker_receipts SET redeemed_at=? "
                           "WHERE session_binding=? AND redeemed_at IS NULL",
                           (now, session_binding))
                db.execute("UPDATE gateway_sessions SET revoked_at=? WHERE session_binding=? "
                           "AND revoked_at IS NULL", (now, session_binding))
                db.execute("UPDATE gateway_active_bindings SET account_id=? WHERE session_binding=?",
                           (account_id, session_binding))
            db.commit()
        finally:
            db.close()
        if row["account_id"] != account_id:
            self._revoke_broker_refs(refs, "account_context_changed")
            if callable(self.admin_resource_authorization_revoke_binding):
                self.admin_resource_authorization_revoke_binding(
                    session_binding, "account_context_changed")

    def invalidate_binding_sessions(self, session_binding: str):
        """Revoke external handles after account switch, preserving Core login."""
        if not isinstance(session_binding, str) or not session_binding:
            return 0
        db = self._connect()
        try:
            refs = db.execute("SELECT DISTINCT gateway_session_refs.session_ref,"
                              "gateway_sessions.target_id,gateway_sessions.gateway_id "
                              "FROM gateway_sessions JOIN gateway_session_refs USING(handle_hash) "
                              "WHERE session_binding=? AND revoked_at IS NULL",
                              (session_binding,)).fetchall()
            db.execute("UPDATE gateway_broker_receipts SET redeemed_at=? "
                       "WHERE session_binding=? AND redeemed_at IS NULL",
                       (_iso(self.clock()), session_binding))
            count = db.execute("UPDATE gateway_sessions SET revoked_at=? WHERE session_binding=? "
                               "AND revoked_at IS NULL", (_iso(self.clock()), session_binding)).rowcount
        finally:
            db.close()
        self._revoke_broker_refs(refs, "gateway_session_revoked")
        if callable(self.admin_resource_authorization_revoke_binding):
            self.admin_resource_authorization_revoke_binding(
                session_binding, "gateway_session_revoked")
        return count

    def _notify_broker_revocation(self, broker_id, session_ref, reason):
        if not callable(self.broker_lease_revoker) or not broker_id or not session_ref:
            return False
        if reason not in {"authorization_revoked", "session_expired", "core_session_revoked",
                          "account_context_changed", "gateway_session_revoked",
                          "receipt_authorization_revoked", "plugin_or_service_unavailable"}:
            reason = "authorization_revoked"
        db = self._connect()
        try:
            db.execute("INSERT INTO gateway_broker_revocations "
                       "(broker_id,session_ref,reason,created_at,attempts,completed_at) "
                       "VALUES(?,?,?,?,0,NULL) ON CONFLICT(broker_id,session_ref) DO UPDATE SET "
                       "reason=excluded.reason WHERE completed_at IS NULL",
                       (broker_id, session_ref, reason, _iso(self.clock())))
            row = db.execute("SELECT completed_at FROM gateway_broker_revocations "
                             "WHERE broker_id=? AND session_ref=?",
                             (broker_id, session_ref)).fetchone()
            if row is None or row["completed_at"] is not None:
                return row is not None
        finally:
            db.close()
        accepted = False
        try:
            result = self.broker_lease_revoker(broker_id, session_ref, reason)
            accepted = result is True
        except Exception:
            pass
        db = self._connect()
        try:
            if accepted:
                db.execute("UPDATE gateway_broker_revocations SET completed_at=? "
                           "WHERE broker_id=? AND session_ref=? AND completed_at IS NULL",
                           (_iso(self.clock()), broker_id, session_ref))
            else:
                db.execute("UPDATE gateway_broker_revocations SET attempts=attempts+1 "
                           "WHERE broker_id=? AND session_ref=? AND completed_at IS NULL",
                           (broker_id, session_ref))
        finally:
            db.close()
        if not accepted:
            self._audit("host", "broker", None, None, "error",
                        "broker_revocation_failed", "POST")
        return accepted

    def retry_pending_broker_revocations(self, *, limit=100):
        """Retry the durable synchronous-revocation outbox after a broker outage."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("gateway_broker_revocation_limit_invalid")
        db = self._connect()
        try:
            rows = db.execute("SELECT broker_id,session_ref,reason FROM gateway_broker_revocations "
                              "WHERE completed_at IS NULL ORDER BY created_at LIMIT ?",
                              (limit,)).fetchall()
        finally:
            db.close()
        return sum(1 for row in rows if self._notify_broker_revocation(
            row["broker_id"], row["session_ref"], row["reason"]))

    def _revoke_broker_refs(self, rows, reason):
        for row in rows:
            policy = self.policies.get((row["gateway_id"], row["target_id"]))
            if policy is not None and policy.broker_id is not None:
                self._notify_broker_revocation(policy.broker_id, row["session_ref"], reason)

    def _audit(self, gateway_id, target_id, subject_id, account_id, result, reason, method):
        digest = lambda value: hashlib.sha256(value.encode("utf-8")).hexdigest()[:24] if value else None
        db = self._connect()
        try:
            db.execute("INSERT INTO gateway_auth_audit(occurred_at,gateway_id,target_id,subject_hash,"
                       "account_hash,result,reason,method) VALUES(?,?,?,?,?,?,?,?)",
                       (_iso(self.clock()), gateway_id, target_id, digest(subject_id),
                        digest(account_id), result, reason, method[:12]))
        finally:
            db.close()

    def audit_rows(self):
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute(
                "SELECT occurred_at,gateway_id,target_id,subject_hash,account_hash,result,reason,method "
                "FROM gateway_auth_audit ORDER BY id"))
        finally:
            db.close()


def create_gateway_authorization_app(host: GatewayAuthorizationHost) -> Flask:
    """Private host API. Its serving socket must be `create_mtls_server` below."""
    app = Flask("47flare-application-gateway-host")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    def peer_gateway():
        sock = request.environ.get("werkzeug.socket")
        if sock is None or not hasattr(sock, "getpeercert"):
            return None
        cert = sock.getpeercert(binary_form=True)
        return hashlib.sha256(cert).hexdigest() if cert else None

    @app.post("/application-gateway/v1/exchange")
    def exchange():
        request_id = request.headers.get("X-Atlas-Request-ID", "")
        if not _REQUEST_ID.fullmatch(request_id):
            request_id = "unavailable"
        fingerprint = peer_gateway()
        if fingerprint is None:
            app.logger.warning("gateway_exchange_denied request_id=%s reason=mtls_peer_missing",
                               request_id)
            return jsonify(error="gateway_authentication_required"), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"target_id", "code"}:
            app.logger.warning("gateway_exchange_denied request_id=%s reason=request_shape_invalid",
                               request_id)
            return jsonify(error="request_invalid"), 400
        try:
            result = host.exchange_handoff(
                peer_certificate_sha256=fingerprint,
                target_id=data.get("target_id", ""), code=data.get("code", ""),
                origin=request.headers.get("Origin", ""), diagnostic_id=request_id)
        except GatewayContractError:
            app.logger.warning("gateway_exchange_denied request_id=%s reason=handoff_rejected",
                               request_id)
            return jsonify(error="exchange_denied"), 403
        app.logger.info("gateway_exchange_accepted request_id=%s", request_id)
        return jsonify(result), 201

    @app.post("/application-gateway/v1/authorize")
    def authorize():
        fingerprint = peer_gateway()
        if fingerprint is None:
            return jsonify(error="gateway_authentication_required"), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(allowed=False, reason="request_invalid"), 400
        try:
            required = {"gateway_id", "request_id", "timestamp", "session_handle",
                        "target_id", "method", "path", "origin"}
            if set(data) - required - {"resource_id"} or not required.issubset(data):
                raise ValueError("request_invalid")
            result = host.authorize(peer_certificate_sha256=fingerprint,
                                    request_=GatewayAuthorizationRequest(**data))
        except (TypeError, ValueError):
            return jsonify(allowed=False, reason="request_invalid"), 400
        response = jsonify(allowed=result.allowed, reason=result.reason,
                           account_id=result.account_id if result.allowed else None,
                           subject_id=result.subject_id if result.allowed else None,
                           resource_id=result.resource_id if result.allowed else None,
                           permission=result.permission if result.allowed else None,
                           service_id=result.service_id if result.allowed else None,
                           broker_receipt=result.broker_receipt if result.allowed else None)
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Vary"] = "*"
        return response, result.status

    @app.post("/application-gateway/v1/receipts/redeem")
    def redeem_broker_receipt():
        fingerprint = peer_gateway()
        if fingerprint is None:
            return jsonify(error="broker_authentication_required"), 401
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"receipt"}:
            return jsonify(error="request_invalid"), 400
        try:
            result = host.redeem_broker_receipt(
                peer_certificate_sha256=fingerprint, receipt=data.get("receipt", ""))
        except GatewayContractError:
            return jsonify(error="receipt_denied"), 403
        response = jsonify(result)
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Vary"] = "*"
        return response, 200

    @app.after_request
    def no_cache(response):
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    return app


def register_gateway_launch_route(app: Flask, host: GatewayAuthorizationHost, *,
                                  context_from_session: Callable,
                                  csrf_validate: Callable):
    """Mount the generic CSRF-protected Core→gateway launch handoff.

    `context_from_session(session, target_id, account_id, resource_id)` is host-owned composition code
    and must derive (never accept) identity, account and version from the live
    Core session. Only the fixed host policy chooses the destination origin.
    """
    from flask import make_response, send_from_directory, session
    from pathlib import Path

    static_root = Path(__file__).resolve().parents[1] / "static"

    @app.get("/dashboard/application-gateway/handoff.js",
             endpoint="core_application_gateway_handoff_js")
    def application_gateway_handoff_js():
        response = send_from_directory(static_root, "application-gateway-handoff.js",
                                       mimetype="application/javascript")
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        return response

    @app.post("/dashboard/application-gateway/launch/<target_id>")
    def launch_application_gateway(target_id):
        request_id = secrets.token_hex(12)
        if csrf_validate() is not True:
            app.logger.info("gateway_handoff_denied request_id=%s reason=csrf_invalid",
                            request_id)
            return jsonify(error="csrf_invalid"), 400
        candidates = [policy for (_gateway, target), policy in host.policies.items()
                      if target == target_id]
        if len(candidates) != 1:
            return jsonify(error="gateway_target_unavailable"), 404
        policy = candidates[0]
        try:
            context = context_from_session(session, target_id,
                                           request.form.get("account_id", ""),
                                           request.form.get("resource_id", ""))
            handoff = host.create_handoff(gateway_id=policy.gateway_id,
                                          target_id=target_id, context=context,
                                          origin=policy.allowed_origins[0])
        except Exception:
            app.logger.info("gateway_handoff_denied request_id=%s reason=authorization_or_context_rejected",
                            request_id)
            return jsonify(error="gateway_target_unavailable"), 403
        source_origin_state, source_origin_value, _source_origin_allowed = _origin_diagnostic(
            request.headers.getlist("Origin"), policy.launch_origins)
        # Flask's deployment logger is WARNING-level in the standalone service.
        # Keep this narrowly scoped sanitized event visible without lowering
        # the application-wide log threshold.
        app.logger.warning(
            "gateway_launch_origin_observed request_id=%s target_id=%s origin_state=%s origin=%s",
            request_id, target_id, source_origin_state, source_origin_value)
        destination = policy.allowed_origins[0] + policy.gateway_path + "/__atlas/handoff"
        code = handoff["code"]
        escaped = code.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;")
        target = target_id.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;")
        correlation = request_id
        html = ("<!doctype html><meta charset=utf-8><title>Opening application</title>"
                f'<form id="handoff" method="post" action="{destination}">'
                f'<input type="hidden" name="code" value="{escaped}">'
                f'<input type="hidden" name="target_id" value="{target}">'
                f'<input type="hidden" name="request_id" value="{correlation}">'
                '</form><script src="/dashboard/application-gateway/handoff.js" defer></script>')
        response = make_response(html, 200)
        response.headers["Content-Type"] = "text/html; charset=utf-8"
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["Referrer-Policy"] = "strict-origin"
        response.headers["X-Atlas-Request-ID"] = request_id
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; form-action "
            + policy.allowed_origins[0]
            + "; base-uri 'none'; frame-ancestors 'none'")
        return response


def create_gateway_proxy_app(*, target_upstreams: Mapping[str, str],
                             target_origins: Mapping[str, str],
                             target_launch_origins: Mapping[str, tuple[str, ...]],
                             host_authorize_url: str, gateway_id: str,
                             certificate: str, private_key: str, host_ca: str,
                             session_secret: str, session_database: str | Path,
                             target_base_paths: Mapping[str, str] | None = None,
                             target_upstream_ca_files: Mapping[str, str] | None = None,
                             cookie_secure: bool = True,
                             request_timeout: float = 15.0):
    """Build an independent fixed-upstream gateway; every proxied request is authorized.

    Upstreams are immutable server configuration. No request parameter can
    select a host. The target application's CSRF form fields, cookies, methods,
    status and body are passed through; its origin remains behind this proxy.
    """
    import requests
    from flask import Flask, abort, make_response, redirect, session as browser_session

    parsed_host_api = urlsplit(host_authorize_url) if isinstance(host_authorize_url, str) else None
    if (not parsed_host_api or parsed_host_api.scheme != "https" or not parsed_host_api.hostname
            or parsed_host_api.username or parsed_host_api.password
            or parsed_host_api.query or parsed_host_api.fragment
            or not target_upstreams or set(target_upstreams) != set(target_origins)
            or set(target_upstreams) != set(target_launch_origins)
            or not all(isinstance(k, str) and isinstance(v, str)
                       for k, v in target_upstreams.items())
            or not isinstance(session_secret, str) or len(session_secret.encode("utf-8")) < 32
            or cookie_secure is not True
            or request_timeout <= 0 or request_timeout > 60):
        raise ValueError("gateway_proxy_configuration_invalid")
    origins = {key: _origin(value) for key, value in target_origins.items()}
    upstream_ca_files = dict(target_upstream_ca_files or {})
    if (not set(upstream_ca_files).issubset(target_upstreams)
            or any(not isinstance(path, str) or not path for path in upstream_ca_files.values())):
        raise ValueError("gateway_proxy_configuration_invalid")
    launch_origins = {key: tuple(_origin(origin) for origin in values)
                      for key, values in target_launch_origins.items()}
    base_paths = dict(target_base_paths or {target: "" for target in target_upstreams})
    if set(base_paths) != set(target_upstreams):
        raise ValueError("gateway_proxy_configuration_invalid")
    for target, value in base_paths.items():
        if (not isinstance(value, str) or len(value) > 256
                or value and (not value.startswith("/") or value.endswith("/")
                              or "//" in value or "?" in value or "#" in value
                              or "%" in value
                              or any(part in {"", ".", ".."} for part in value[1:].split("/")))):
            raise ValueError("gateway_proxy_configuration_invalid")
    origin_paths = [(urlsplit(origins[target]).netloc.lower(), base_paths[target])
                    for target in origins]
    if len(set(origin_paths)) != len(origin_paths):
        raise ValueError("gateway_proxy_configuration_invalid")
    for index, (left_host, left_path) in enumerate(origin_paths):
        for right_host, right_path in origin_paths[index + 1:]:
            if (left_host == right_host and
                    (left_path.startswith(right_path + "/")
                     or right_path.startswith(left_path + "/"))):
                raise ValueError("gateway_proxy_configuration_invalid")

    def path_matches(path, prefix):
        return not prefix or path == prefix or path.startswith(prefix + "/")

    def app_path(target, path="/"):
        prefix = base_paths[target]
        suffix = path if path.startswith("/") else "/" + path
        if not prefix:
            return suffix
        if suffix == prefix:
            return prefix + "/"
        if suffix.startswith(prefix + "/"):
            return suffix
        return prefix + suffix

    def same_upstream(left, right):
        """Require the exact same upstream origin and base path before remapping."""
        left_url, right_url = urlsplit(left), urlsplit(right)
        return ((left_url.scheme.lower(), left_url.netloc.lower(), left_url.path.rstrip("/"))
                == (right_url.scheme.lower(), right_url.netloc.lower(), right_url.path.rstrip("/")))

    def remap_sibling_gateway_path(target_id, path):
        """Keep public absolute redirects bound to the current target when the
        upstream uses a canonical URL from a sibling Gateway mount.

        This is intentionally limited to non-empty, non-overlapping mounts that
        share the same public origin and exact upstream. Other targets retain
        their original URL and are still subject to normal target-bound session
        authorization on the next request.
        """
        for sibling_id, sibling_prefix in base_paths.items():
            if (sibling_id == target_id or not sibling_prefix
                    or not path_matches(path, sibling_prefix)
                    or not base_paths[target_id]
                    or not same_upstream(target_upstreams[target_id], target_upstreams[sibling_id])
                    or _origin(origins[target_id]) != _origin(origins[sibling_id])):
                continue
            suffix = path[len(sibling_prefix):]
            if not suffix:
                suffix = "/"
            elif not suffix.startswith("/"):
                continue
            return app_path(target_id, suffix)
        return None

    app = Flask("47flare-application-gateway")
    app.secret_key = session_secret
    app.config.update(SESSION_COOKIE_NAME="atlas_gateway_session",
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=cookie_secure,
                      # Lax permits the safe top-level GET following the
                      # cross-origin POST handoff; cookies are never sent on
                      # cross-site mutating requests.
                      SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
                      MAX_CONTENT_LENGTH=16 * 1024 * 1024,
                      SESSION_COOKIE_PATH=(next(iter(set(base_paths.values()))) + "/"
                          if len(set(base_paths.values())) == 1 and next(iter(set(base_paths.values())))
                          else "/"))
    session_path = Path(session_database)
    if session_path.is_symlink():
        raise ValueError("gateway_session_store_invalid")
    session_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        if session_path.exists() and (stat.S_IMODE(session_path.stat().st_mode) & 0o077
                                      or session_path.stat().st_uid != os.geteuid()):
            raise ValueError("gateway_session_store_permissions_invalid")
        os.chmod(session_path, 0o600) if session_path.exists() else None
    old_umask = os.umask(0o077) if os.name != "nt" else None
    try:
        db = sqlite3.connect(str(session_path))
    finally:
        if old_umask is not None:
            os.umask(old_umask)
    try:
        db.execute("CREATE TABLE IF NOT EXISTS gateway_browser_sessions ("
                   "sid_hash TEXT PRIMARY KEY,target_id TEXT NOT NULL,handle TEXT NOT NULL,"
                   "expires_at TEXT NOT NULL)")
        db.commit()
    finally:
        db.close()
    if os.name != "nt":
        os.chmod(session_path, 0o600)

    def session_db():
        connection = sqlite3.connect(str(session_path), timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        return connection
    def new_http_session():
        client = requests.Session()
        client.trust_env = False
        return client

    def target_for_request():
        # Route by an explicit configured HTTPS origin, never by a forwarded
        # host and fixed path prefix, never by a forwarded header.
        host = request.host.lower()
        matches = [target for target, origin in origins.items()
                   if urlsplit(origin).netloc.lower() == host
                   and path_matches(request.path, base_paths[target])]
        return matches[0] if len(matches) == 1 else None

    def handoff_rejection_reason():
        request_id = request.form.get("request_id", "")
        if not _REQUEST_ID.fullmatch(request_id):
            request_id = secrets.token_hex(12)
            reason = "correlation_id_missing_or_invalid"
        else:
            reason = None
        host_targets = [target for target, origin in origins.items()
                        if urlsplit(origin).netloc.lower() == request.host.lower()]
        path_targets = [target for target, prefix in base_paths.items()
                        if path_matches(request.path, prefix)]
        target_id = target_for_request()
        origin_state, origin_value, origin_exact_match = _origin_diagnostic(
            request.headers.getlist("Origin"),
            launch_origins.get(target_id, ()))
        if reason is None:
            # Multiple fixed targets may intentionally share the same public
            # origin. The base path and the host together select one target.
            if not host_targets:
                reason = "gateway_host_unmatched"
            elif len(path_targets) != 1:
                reason = "gateway_path_prefix_unmatched"
            elif target_id is None:
                reason = "gateway_target_ambiguous"
            elif request.scheme != "https":
                reason = "gateway_https_required"
            elif request.path != app_path(target_id, "/__atlas/handoff"):
                reason = "gateway_handoff_path_mismatch"
            elif request.form.get("target_id", "") != target_id:
                reason = "gateway_target_id_mismatch"
            elif origin_state == "missing":
                reason = "gateway_launch_origin_missing"
            elif origin_state == "opaque":
                reason = "gateway_launch_origin_opaque"
            elif origin_state in {"empty", "duplicate", "invalid"}:
                reason = "gateway_launch_origin_invalid"
            elif origin_state == "normalization_divergence":
                reason = "gateway_launch_origin_normalization_mismatch"
            elif not origin_exact_match:
                reason = "gateway_launch_origin_not_allowlisted"
            elif not _OPAQUE.fullmatch(request.form.get("code", "")):
                reason = "gateway_handoff_code_invalid"
        return request_id, target_id, reason, origin_state, origin_value

    def redeem_handoff():
        """Redeem the browser POST after the configured prefix is matched."""
        code = request.form.get("code", "")
        target_id = target_for_request()
        request_id, diagnostic_target, rejection, origin_state, origin_value = \
            handoff_rejection_reason()
        if rejection is not None:
            app.logger.warning(
                "gateway_handoff_rejected request_id=%s target_id=%s reason=%s "
                "origin_state=%s origin=%s",
                request_id, diagnostic_target or "unmatched", rejection,
                origin_state, origin_value)
            response = make_response("Bad Request", 400)
            response.headers["X-Atlas-Request-ID"] = request_id
            response.headers["Cache-Control"] = "no-store, private, max-age=0"
            return response
        origin = origins[target_id]
        try:
            client = new_http_session()
            try:
                response = client.post(host_authorize_url.rstrip("/") + "/exchange",
                                       json={"target_id": target_id, "code": code},
                                       headers={"Origin": origin,
                                                "X-Atlas-Request-ID": request_id},
                                       cert=(certificate, private_key),
                                       verify=host_ca, timeout=request_timeout)
            finally:
                client.close()
            response.raise_for_status()
            payload = response.json()
            if not _OPAQUE.fullmatch(payload.get("session_handle", "")):
                abort(503)
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            app.logger.warning("gateway_handoff_exchange_failed request_id=%s status=%s",
                               request_id, status)
            abort(503)
        except (requests.RequestException, ValueError):
            app.logger.warning("gateway_handoff_exchange_failed request_id=%s reason=transport_or_response_invalid",
                               request_id)
            abort(503)
        browser_session.clear()
        browser_session.permanent = True
        sid = secrets.token_urlsafe(32)
        db = session_db()
        try:
            db.execute("INSERT INTO gateway_browser_sessions VALUES(?,?,?,?)",
                       (hashlib.sha256(sid.encode("ascii")).hexdigest(), target_id,
                        payload["session_handle"], payload["expires_at"]))
            db.commit()
        finally:
            db.close()
        browser_session["gateway_sid"] = sid
        result = redirect(app_path(target_id), code=303)
        result.headers["X-Atlas-Request-ID"] = request_id
        app.logger.info(
            "gateway_handoff_redeemed request_id=%s target_id=%s origin_state=%s origin=%s",
            request_id, target_id, origin_state, origin_value)
        return result

    app.add_url_rule("/__atlas/handoff", endpoint="redeem_handoff_default",
                     view_func=redeem_handoff, methods=["POST"])
    for target_id, prefix in base_paths.items():
        if prefix:
            app.add_url_rule(prefix + "/__atlas/handoff",
                             endpoint="redeem_handoff_" + re.sub(r"[^A-Za-z0-9_]", "_", target_id),
                             view_func=redeem_handoff, methods=["POST"])

    @app.route("/", defaults={"subpath": ""},
               methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    @app.route("/<path:subpath>",
               methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    def proxy(subpath):
        target_id = target_for_request()
        upstream = target_upstreams.get(target_id) if target_id else None
        prefix = base_paths.get(target_id, "") if target_id else ""
        full_path = request.path
        if prefix and full_path == prefix:
            subpath = ""
        elif prefix and full_path.startswith(prefix + "/"):
            subpath = full_path[len(prefix) + 1:]
        elif prefix:
            abort(404)
        sid = browser_session.get("gateway_sid")
        if (target_id is None or not upstream or request.scheme != "https"
                or not isinstance(sid, str) or not _OPAQUE.fullmatch(sid)):
            abort(401)
        db = session_db()
        try:
            stored = db.execute("SELECT target_id,handle,expires_at FROM gateway_browser_sessions "
                                "WHERE sid_hash=?",
                                (hashlib.sha256(sid.encode("ascii")).hexdigest(),)).fetchone()
        finally:
            db.close()
        if stored is None or stored["target_id"] != target_id:
            abort(401)
        handle = stored["handle"]
        request_id, timestamp = secrets.token_urlsafe(24), int(_now().timestamp())
        path = "/" + subpath
        auth_payload = {"gateway_id": gateway_id, "request_id": request_id,
                        "timestamp": timestamp, "session_handle": handle,
                        "target_id": target_id, "method": request.method,
                        "path": path, "origin": origins[target_id]}
        try:
            client = new_http_session()
            try:
                auth_response = client.post(host_authorize_url.rstrip("/") + "/authorize",
                                           json=auth_payload,
                                           cert=(certificate, private_key), verify=host_ca,
                                           timeout=request_timeout)
            finally:
                client.close()
            auth_payload_result = auth_response.json()
            required_claims = ("subject_id", "account_id", "resource_id",
                               "permission", "service_id")
            if (auth_response.status_code != 200
                    or not isinstance(auth_payload_result, dict)
                    or auth_payload_result.get("allowed") is not True
                    or any(not isinstance(auth_payload_result.get(name), str)
                           or not auth_payload_result[name]
                           for name in required_claims)):
                if (isinstance(auth_payload_result, dict)
                        and auth_payload_result.get("reason") == "session_expired"):
                    abort(401)
                abort(403)
        except (requests.RequestException, ValueError, TypeError):
            abort(503)
        # Strip hop-by-hop, Atlas authority and browser-supplied proxy headers.
        blocked = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
                   "te", "trailers", "transfer-encoding", "upgrade", "host",
                   "authorization", "cookie", "x-atlas-resource-id", "forwarded",
                   "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}
        headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in blocked and not k.lower().startswith("x-atlas-")}
        # These headers come only from the live host authorization response.
        headers.update({"X-Atlas-Subject-ID": auth_payload_result["subject_id"],
                        "X-Atlas-Account-ID": auth_payload_result["account_id"],
                        "X-Atlas-Resource-ID": auth_payload_result["resource_id"],
                        "X-Atlas-Permission": auth_payload_result["permission"],
                        "X-Atlas-Service-ID": auth_payload_result["service_id"]})
        broker_receipt = auth_payload_result.get("broker_receipt")
        if broker_receipt is not None:
            if not isinstance(broker_receipt, str) or not _OPAQUE.fullmatch(broker_receipt):
                abort(503)
            headers["X-Atlas-Authorization-Receipt"] = broker_receipt
        target_url = upstream.rstrip("/") + path
        # Application cookies are partitioned by the opaque Gateway session.
        # Core and Gateway cookies are never forwarded, even when they share
        # the public hostname with the proxied application.
        cookie_scope = hashlib.sha256(sid.encode("ascii")).hexdigest()
        cookie_prefix = f"atlas_app_{cookie_scope}_"
        upstream_cookies = {name[len(cookie_prefix):]: value
                            for name, value in request.cookies.items()
                            if name.startswith(cookie_prefix)
                            and len(name) > len(cookie_prefix)}
        try:
            client = new_http_session()
            try:
                upstream_response = client.request(request.method, target_url,
                                                   params=request.args, data=request.get_data(),
                                                   headers=headers, cookies=upstream_cookies,
                                                   allow_redirects=False, timeout=request_timeout,
                                                   stream=False,
                                                   verify=upstream_ca_files.get(target_id, True))
            finally:
                client.close()
        except requests.RequestException:
            abort(502)
        output = make_response(upstream_response.content, upstream_response.status_code)
        get_set_cookie = getattr(upstream_response.raw.headers, "getlist", None)
        set_cookies = (get_set_cookie("Set-Cookie") if callable(get_set_cookie) else [])
        if not set_cookies and upstream_response.headers.get("Set-Cookie"):
            set_cookies = [upstream_response.headers["Set-Cookie"]]
        upstream_origin = urlsplit(upstream)
        gateway_origin = urlsplit(origins[target_id])
        for name, value in upstream_response.headers.items():
            if name.lower() in {"content-type", "cache-control",
                                "location", "content-disposition", "etag", "last-modified"}:
                if name.lower() == "location":
                    location = urlsplit(value)
                    if location.netloc and (location.scheme, location.netloc.lower()) == (
                            upstream_origin.scheme, upstream_origin.netloc.lower()):
                        value = urlunsplit((gateway_origin.scheme, gateway_origin.netloc,
                                            app_path(target_id, location.path or "/"),
                                            location.query, location.fragment))
                    elif location.netloc and (location.scheme, location.netloc.lower()) == (
                            gateway_origin.scheme, gateway_origin.netloc.lower()):
                        remapped_path = remap_sibling_gateway_path(target_id, location.path)
                        if remapped_path is not None:
                            value = urlunsplit((location.scheme, location.netloc,
                                                remapped_path, location.query,
                                                location.fragment))
                    elif (prefix and not location.netloc and location.path.startswith("/")):
                        value = urlunsplit(("", "", app_path(target_id, location.path),
                                            location.query, location.fragment))
                    elif location.netloc and (location.scheme, location.netloc.lower()) != (
                            gateway_origin.scheme, gateway_origin.netloc.lower()):
                        abort(502)
                # make_response() has already initialized Content-Type and
                # Content-Length. Replace single-value headers instead of
                # appending duplicates; in particular jQuery may interpret a
                # duplicate text/html + application/json Content-Type as HTML
                # and pass JSON text to phpMyAdmin's responseHandler.
                # requests transparently decompresses upstream bodies, so let
                # Flask calculate the downstream Content-Length from the body
                # actually sent rather than forwarding the upstream length.
                output.headers[name] = value
        for value in set_cookies:
            value = re.sub(r"(?i);\s*domain=[^;]+", "", value)
            cookie_name = re.match(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]+)=", value)
            if cookie_name is None:
                abort(502)
            # Prefixing avoids collisions with the Core and Gateway cookies;
            # the prefix is reversed only for this Gateway session.
            value = cookie_prefix + value
            path_match = re.search(r"(?i);\s*path=([^;]*)", value)
            if not path_match:
                value += "; Path=" + app_path(target_id)
            elif prefix:
                upstream_cookie_path = path_match.group(1).strip() or "/"
                if not path_matches(upstream_cookie_path, prefix):
                    remapped_cookie_path = remap_sibling_gateway_path(
                        target_id, upstream_cookie_path)
                    if remapped_cookie_path is None:
                        remapped_cookie_path = app_path(target_id, upstream_cookie_path)
                    value = (value[:path_match.start(1)] + remapped_cookie_path
                             + value[path_match.end(1):])
            if not re.search(r"(?i);\s*secure(?:;|$)", value):
                value += "; Secure"
            output.headers.add("Set-Cookie", value)
        output.headers["Cache-Control"] = "no-store"
        output.headers["X-Content-Type-Options"] = "nosniff"
        return output

    @app.get("/health")
    def health():
        return {"status": "ok", "authorization": "per-request"}, 200

    for target_id, prefix in base_paths.items():
        if prefix:
            app.add_url_rule(prefix + "/health", endpoint="health_" +
                             re.sub(r"[^A-Za-z0-9_]", "_", target_id),
                             view_func=health, methods=["GET"])

    @app.after_request
    def protect_gateway_responses(response):
        response.headers["Cache-Control"] = "no-store, private, max-age=0"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    return app


def serve_mtls(app, *, host, port, certificate, private_key, client_ca,
               client_certificate_fingerprints):
    """Expose host API with mandatory mTLS and an explicit certificate allowlist."""
    server = create_mtls_server(app, host=host, port=port, certificate=certificate,
                                private_key=private_key, client_ca=client_ca,
                                client_certificate_fingerprints=client_certificate_fingerprints)
    server.serve_forever()


def load_standalone_gateway_host(*, instance_root, administration, auth_store,
                                 plugin_manager, resource_registry,
                                 broker_lease_revoker=None,
                                 admin_resource_authorization=None):
    """Compose the generic contract against canonical standalone Core stores.

    Returns `None` if the host-owned private allowlist is not installed. The
    JSON file contains policies, HTTPS origins and public certificate
    fingerprints; no private keys, credentials, or upstream URLs belong there.
    Broker policies fail closed unless the host composition registers a
    synchronous `broker_lease_revoker(broker_id, gateway_session_ref, reason)`.
    """
    path = Path(instance_root) / "application-gateway.json"
    if not path.exists():
        return None
    if path.is_symlink():
        raise GatewayContractError("gateway_config_invalid")
    if os.name != "nt":
        metadata = path.stat()
        if (stat.S_IMODE(metadata.st_mode) & 0o077
                or hasattr(os, "geteuid") and metadata.st_uid != os.geteuid()):
            raise GatewayContractError("gateway_config_permissions_invalid")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(document, dict)
                or set(document) - {"format", "gateways", "brokers"}
                or not {"format", "gateways"}.issubset(document)
                or document["format"] != 1 or not isinstance(document["gateways"], list)
                or not document["gateways"] or len(document["gateways"]) > 32
                or not isinstance(document.get("brokers", []), list)
                or len(document.get("brokers", [])) > 16):
            raise ValueError("config_shape")
        policies, certificates, broker_certificates = [], {}, {}
        for broker in document.get("brokers", []):
            if (not isinstance(broker, dict)
                    or set(broker) != {"broker_id", "certificate_sha256"}):
                raise ValueError("broker_shape")
            broker_id = _identifier(broker["broker_id"], "broker_id")
            fingerprint = broker["certificate_sha256"]
            if (not isinstance(fingerprint, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", fingerprint)
                    or fingerprint in certificates or fingerprint in broker_certificates):
                raise ValueError("broker_certificate_fingerprint")
            broker_certificates[fingerprint] = broker_id
        required = {"gateway_id", "certificate_sha256", "target_id", "plugin_id",
                    "service_key", "permission", "resource_type", "allowed_origins",
                    "launch_origins"}
        optional = {"methods", "session_ttl_seconds", "request_skew_seconds",
                    "gateway_path", "broker_id", "admin_operation",
                    "required_permissions"}
        for entry in document["gateways"]:
            if (not isinstance(entry, dict) or not required.issubset(entry)
                    or set(entry) - required - optional):
                raise ValueError("entry_shape")
            fingerprint = entry["certificate_sha256"]
            if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                raise ValueError("certificate_fingerprint")
            if fingerprint in broker_certificates:
                raise ValueError("certificate_role_collision")
            prior = certificates.get(fingerprint)
            if prior is not None and prior != entry["gateway_id"]:
                raise ValueError("certificate_mapping")
            certificates[fingerprint] = entry["gateway_id"]
            source = plugin_manager.sources.get(entry["plugin_id"])
            manifest = getattr(source, "manifest", None)
            if manifest is None:
                raise ValueError("gateway_policy_plugin_not_in_composition")
            if manifest.name != entry["plugin_id"]:
                raise ValueError("gateway_policy_plugin_identity_mismatch")
            if entry["service_key"] not in manifest.services:
                raise ValueError("gateway_policy_service_not_declared")
            if entry["permission"] not in manifest.permissions:
                raise ValueError("gateway_policy_permission_not_declared")
            required_permissions = entry.get("required_permissions", [])
            if (not isinstance(required_permissions, list)
                    or len(set(required_permissions)) != len(required_permissions)
                    or any(not isinstance(permission, str)
                           or permission not in manifest.permissions
                           for permission in required_permissions)):
                raise ValueError("gateway_policy_required_permission_not_declared")
            # Older host policies list only additive permissions. Normalize both
            # that shape and the canonical full set before policy validation.
            required_permissions = tuple(dict.fromkeys(
                (*required_permissions, entry["permission"])))
            if entry["resource_type"] not in {
                    item.get("id") for item in manifest.resource_types}:
                raise ValueError("gateway_policy_resource_not_declared")
            broker_id = entry.get("broker_id")
            if broker_id is not None and broker_id not in set(broker_certificates.values()):
                raise ValueError("gateway_broker_not_approved")
            gateway_policy = GatewayTargetPolicy(
                gateway_id=entry["gateway_id"], target_id=entry["target_id"],
                plugin_id=entry["plugin_id"], service_key=entry["service_key"],
                permission=entry["permission"], resource_type=entry["resource_type"],
                allowed_origins=tuple(entry["allowed_origins"]),
                launch_origins=tuple(entry["launch_origins"]),
                methods=tuple(entry.get("methods", ("GET", "HEAD", "POST"))),
                session_ttl_seconds=entry.get("session_ttl_seconds", 900),
                request_skew_seconds=entry.get("request_skew_seconds", 30),
                gateway_path=entry.get("gateway_path", ""), broker_id=broker_id,
                admin_operation=entry.get("admin_operation"),
                required_permissions=tuple(required_permissions))
            if gateway_policy.admin_operation is not None:
                validator = getattr(admin_resource_authorization,
                                    "validate_gateway_policy", None)
                if not callable(validator) or validator(gateway_policy) is not True:
                    raise ValueError("gateway_admin_operation_not_approved")
            policies.append(gateway_policy)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise GatewayContractError("gateway_config_invalid") from exc

    def identity_live(subject, version, _binding, role):
        if role == "superadmin":
            row = auth_store.get_active_admin(subject)
            return bool(row and row["role"] == "superadmin"
                        and row["session_version"] == version)
        return administration.client_identity(subject, version) == subject

    def membership_live(subject, account_id, role):
        if role == "superadmin":
            return administration.account_is_active(account_id) is True
        return administration.select_client_account(subject, account_id) is not None

    def resolve_service_id(account_id, plugin_id, service_key):
        rows = [item for item in administration.resource_services_for_account(account_id)
                if item["plugin_id"] == plugin_id and item["service_key"] == service_key]
        return rows[0]["id"] if len(rows) == 1 else None

    def service_live(account_id, service_id, plugin_id):
        return administration.resource_service_is_active(account_id, service_id, plugin_id)

    def plugin_live(plugin_id):
        return plugin_manager.states.get(plugin_id) == "enabled"

    def authorize(subject, role, account_id, permission, resource_id):
        if role == "superadmin":
            # Superadmin access is handled only by the explicit scoped grant
            # path below; never treat the role itself as plugin permission.
            return False
        return (permission in plugin_manager.permissions
                and administration.has_permission(subject, account_id, permission, resource_id))

    def resource_live(account_id, plugin_id, service_id, resource_type, resource_id):
        return resource_registry.is_active_resource(
            account_id=account_id, plugin_id=plugin_id, service_id=service_id,
            resource_type=resource_type, resource_id=resource_id,
            active_plugin=plugin_live)

    return GatewayAuthorizationHost(
        Path(instance_root) / "application-gateway.sqlite3",
        policies=tuple(policies), certificate_gateway_ids=certificates,
        certificate_broker_ids=broker_certificates,
        broker_lease_revoker=broker_lease_revoker,
        identity_is_live=identity_live, membership_is_live=membership_live,
        resolve_service_id=resolve_service_id, service_is_live=service_live,
        plugin_is_live=plugin_live, authorize=authorize,
        resource_is_live=resource_live,
        admin_resource_authorization_is_live=(
            admin_resource_authorization.revalidate_gateway
            if admin_resource_authorization is not None else None),
        admin_resource_authorization_revoke_binding=(
            admin_resource_authorization.revoke_binding
            if admin_resource_authorization is not None else None))


def standalone_launch_context(*, session_data, target_id, account_id, resource_id,
                              host, identity_service, administration,
                              plugin_manager, resource_registry,
                              admin_resource_authorization=None,
                              issue_admin_authorization=True):
    """Derive a launch context from the current signed Core session and live records."""
    policy = next((policy for (_gateway, target), policy in host.policies.items()
                   if target == target_id), None)
    identity = identity_service.current_identity()
    if policy is None or identity is None or not account_id or not resource_id:
        raise GatewayContractError("gateway_context_unavailable")
    if identity.role == "client":
        if identity.account_id != account_id:
            raise GatewayContractError("gateway_account_mismatch")
        version = session_data.get("standalone_client_version")
    elif identity.role == "superadmin":
        if administration.account_is_active(account_id) is not True:
            raise GatewayContractError("gateway_account_unavailable")
        version = session_data.get("standalone_session_version")
    else:
        raise GatewayContractError("gateway_identity_unavailable")
    binding = session_data.get("standalone_gateway_binding")
    if not isinstance(binding, str) or type(version) is not int:
        raise GatewayContractError("gateway_session_unavailable")
    admin_authorization_ref = None
    admin_operation = None
    service_rows = [item for item in administration.resource_services_for_account(account_id)
                    if item["plugin_id"] == policy.plugin_id
                    and item["service_key"] == policy.service_key]
    if len(service_rows) != 1:
        raise GatewayContractError("gateway_service_unavailable")
    service_id = service_rows[0]["id"]
    if (plugin_manager.states.get(policy.plugin_id) != "enabled"
            or administration.resource_service_is_active(account_id, service_id,
                                                         policy.plugin_id) is not True):
        raise GatewayContractError("gateway_service_unavailable")
    if identity.role == "client":
        for permission in policy.required_permissions:
            if (permission not in plugin_manager.permissions
                    or administration.has_permission(identity.subject_id, account_id,
                                                     permission, resource_id) is not True):
                raise GatewayContractError("gateway_permission_denied")
    if resource_registry.is_active_resource(
            account_id=account_id, plugin_id=policy.plugin_id,
            service_id=service_id, resource_type=policy.resource_type,
            resource_id=resource_id,
            active_plugin=lambda plugin_id: plugin_manager.states.get(plugin_id) == "enabled") is not True:
        raise GatewayContractError("gateway_resource_unavailable")
    if identity.role == "superadmin" and issue_admin_authorization:
        if admin_resource_authorization is None or policy.admin_operation is None:
            raise GatewayContractError("gateway_admin_authorization_required")
        operation = request.form.get("operation", "")
        if operation != policy.admin_operation:
            raise GatewayContractError("gateway_admin_operation_required")
        try:
            grant = admin_resource_authorization.issue_gateway(
                context={"subject_id": identity.subject_id,
                         "account_id": account_id, "resource_id": resource_id,
                         "role": identity.role},
                policy=policy, operation=operation,
                session_binding=binding, session_version=version,
                request_method=request.method)
        except Exception as exc:
            raise GatewayContractError("gateway_admin_authorization_denied") from exc
        admin_authorization_ref = grant.authorization_ref
        admin_operation = operation
    return GatewaySessionContext(identity.subject_id, binding, account_id, version,
                                 resource_id, identity.role,
                                 admin_authorization_ref, admin_operation)


def create_mtls_server(app, *, host, port, certificate, private_key,
                       client_ca, client_certificate_fingerprints,
                       protect_all_routes=False):
    """Create an HTTPS/WGSI server requiring a mapped gateway client cert.

    The caller owns the process lifecycle. No fallback to plaintext is offered.
    """
    import ssl
    from werkzeug.serving import WSGIRequestHandler

    class PrivateRequestHandler(WSGIRequestHandler):
        # Query strings and protocol errors may contain application-supplied
        # secrets. Gateway request paths are intentionally absent from logs.
        def log_message(self, _format, *args):
            return

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(certificate), str(private_key))
    context.load_verify_locations(cafile=str(client_ca))
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = False
    # Let Werkzeug build the WSGI environment with ``wsgi.url_scheme=https``.
    # Wrapping the socket after make_server() completes TLS but leaves the
    # request scheme as ``http``, which makes the Gateway reject valid HTTPS
    # handoffs before the mTLS exchange.
    server = make_server(host, port, app, threaded=True,
                         request_handler=PrivateRequestHandler,
                         ssl_context=context)
    # Reject a CA-signed but unapproved client at the application layer too.
    # The app sees only a hash of the verified peer certificate.
    app.extensions["47flare.gateway.allowed_certificates"] = frozenset(
        client_certificate_fingerprints)
    original = app.view_functions
    for endpoint, view in tuple(original.items()):
        if protect_all_routes or endpoint in ("exchange", "authorize"):
            def guarded(*args, view=view, **kwargs):
                sock = request.environ.get("werkzeug.socket")
                cert = sock.getpeercert(binary_form=True) if sock and hasattr(sock, "getpeercert") else None
                fingerprint = hashlib.sha256(cert).hexdigest() if cert else None
                if fingerprint not in app.extensions["47flare.gateway.allowed_certificates"]:
                    return jsonify(error="gateway_authentication_required"), 401
                return view(*args, **kwargs)
            app.view_functions[endpoint] = guarded
    return server
