"""Core-owned OAuth authorization for external, read-only integrations.

OAuth protocol parsing, PKCE and token endpoint validation are delegated to
Authlib. Core owns client/grant persistence, the human consent boundary and
live authorization against existing identity and account stores.
"""
from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from flask import (Blueprint, abort, current_app, g, has_request_context, jsonify,
                   redirect, render_template_string, request, session)

from .contracts import AuthorizationDecision, AuthorizationRequest, ClientContext, Identity
from .assistant_action_schema import redact_write_only_parameters

_SCOPES = frozenset({"mcp:read", "mcp:write", "mcp:execute", "mcp:delete", "mcp:admin"})
_TEST_CLIENT_NAME_PREFIX = "47Flare MCP DEV validation"
_RESOURCE = "https://mc.47flare.com/mcp"
_READ_ONLY_TOOL_NAMES = frozenset({
    "current_identity", "available_accounts", "available_services",
    "effective_permissions", "account_entitlements", "authorized_resources", "search_accounts",
    "search_resources", "resolve_resource_reference",
})
_OAUTH_PRINCIPAL: ContextVar["OAuthPrincipal | None"] = ContextVar(
    "47flare_external_oauth_principal", default=None)
_OAUTH_ACTION_LEASE: ContextVar["_OAuthActionLease | None"] = ContextVar(
    "47flare_external_oauth_action_lease", default=None)


@dataclass
class _OAuthActionLease:
    """Mutable validity marker prevents copied contexts surviving dispatch."""
    principal: Any
    client: ClientContext
    action_id: str
    active: bool = True


def _oauth_action_lease(principal, client, action_id):
    from contextlib import contextmanager

    @contextmanager
    def scope():
        if (_OAUTH_PRINCIPAL.get() != principal
                or not isinstance(client, ClientContext)
                or client.access_account_id not in principal.account_ids
                or not isinstance(action_id, str) or not action_id):
            raise PermissionError("assistant_action_context_invalid")
        lease = _OAuthActionLease(principal, client, action_id)
        token = _OAUTH_ACTION_LEASE.set(lease)
        try:
            yield lease
        finally:
            lease.active = False
            _OAUTH_ACTION_LEASE.reset(token)
    return scope()


class _RefreshReplay(Exception):
    """Raised internally after committing family revocation for a replay."""


class _AuthorizationCodeReplay(Exception):
    """Raised when an authorization code has already been claimed."""


def _now() -> int:
    return int(time.time())


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "strict")).hexdigest()


def _oauth_flow_correlation_id(state: Any) -> str | None:
    """Derive a stable, value-free flow reference from the OAuth state value.

    OAuth state is high entropy and remains the client's secret correlation
    input. Only a namespaced SHA-256 digest is persisted or emitted.
    """
    if not isinstance(state, str) or not state or len(state) > 2048:
        return None
    try:
        material = b"47flare-mcp-oauth-flow-v1\0" + state.encode("utf-8", "strict")
    except UnicodeError:
        return None
    return hashlib.sha256(material).hexdigest()[:32]


def _safe_redirect_uri(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        if (parsed.username is not None or parsed.password is not None
                or parsed.fragment or not parsed.hostname):
            return False
        if parsed.port == 0:
            return False
        if parsed.scheme == "https":
            return True
        return (parsed.scheme == "http" and parsed.hostname in {
            "localhost", "127.0.0.1", "::1", "[::1]"})
    except (TypeError, ValueError):
        return False


def _redirect_uri_csp_origin(value: Any) -> str | None:
    """Build a CSP origin source from an already validated OAuth redirect URI."""
    if not _safe_redirect_uri(value):
        return None
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if not host or any(char.isspace() or ord(char) < 0x21 for char in host):
        return None
    if ":" in host:
        import ipaddress
        try:
            host = f"[{ipaddress.IPv6Address(host).compressed}]"
        except ValueError:
            return None
    else:
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return None
        labels = host.split(".")
        if (not host or any(not label for label in labels)
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in labels)):
            return None
    if port is not None:
        host += f":{port}"
    return f"{parsed.scheme.lower()}://{host}"


def _safe_authorization_response_fields(response, *, expected_state=None,
                                        expected_issuer=None):
    """Return bounded, value-free diagnostics for an OAuth redirect response."""
    fields = {
        "response_status": (response.status_code
                            if isinstance(response.status_code, int) else 0),
        "location_present": False,
        "callback_scheme": "none",
        "callback_host": "none",
        "callback_port": "none",
        "callback_path": "none",
        "query_keys": "none",
        "code_present": False,
        "state_present": False,
        "state_matches": False,
        "issuer_present": False,
        "issuer_matches": False,
        "error_present": False,
    }
    location = response.headers.get("Location")
    if not isinstance(location, str) or not location or len(location) > 2048:
        return fields
    fields["location_present"] = True
    try:
        parsed = urlsplit(location)
        host = parsed.hostname
        port = parsed.port
        values = dict(parse_qsl(parsed.query, keep_blank_values=True,
                                max_num_fields=32))
    except (TypeError, ValueError):
        fields["callback_scheme"] = "invalid"
        return fields

    loopback_hosts = {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme == "http" and host in loopback_hosts:
        fields["callback_scheme"] = "http"
        fields["callback_host"] = host
        fields["callback_port"] = str(port if port is not None else 80)
        fields["callback_path"] = (parsed.path if parsed.path in {
            "/callback", "/oauth/callback"} else "other")
    elif parsed.scheme == "https" and host:
        fields["callback_scheme"] = "https"
        fields["callback_host"] = "https_external"
        fields["callback_path"] = "other"
    else:
        fields["callback_scheme"] = "other"

    safe_keys = {key for key in values if key in {"code", "state", "iss", "error"}}
    fields["query_keys"] = ",".join(sorted(safe_keys)) or "none"
    fields["code_present"] = bool(values.get("code"))
    fields["state_present"] = bool(values.get("state"))
    fields["state_matches"] = (isinstance(expected_state, str)
                                and values.get("state") == expected_state)
    fields["issuer_present"] = bool(values.get("iss"))
    fields["issuer_matches"] = (isinstance(expected_issuer, str)
                                 and values.get("iss") == expected_issuer.rstrip("/"))
    fields["error_present"] = bool(values.get("error"))
    return fields


class OAuthStore:
    """Private OAuth persistence; bearer credentials are never stored raw."""

    def __init__(self, path: str | Path, *, rate_key: bytes, clock=None,
                 authorization_coordinator=None):
        self.path = Path(path)
        if not self.path.is_absolute() or self.path.is_symlink():
            raise ValueError("external_oauth_database_path_invalid")
        if not isinstance(rate_key, bytes) or len(rate_key) < 32:
            raise ValueError("external_oauth_rate_key_invalid")
        self.rate_key = rate_key
        self.clock = clock or time.time
        self.authorization_coordinator = authorization_coordinator
        self.refresh_reuse_audit = None
        self.authorization_code_reuse_audit = None
        self.assistant_action_family_revoker = None
        self.client_lookup_diagnostic = None
        self.authorization_code_issued_diagnostic = None

    def _connect(self):
        if not self.path.exists() or self.path.is_symlink():
            raise RuntimeError("external_oauth_store_unavailable")
        if self.authorization_coordinator is not None:
            from .authorization_coordinator import coordinated_sqlite_connect
            db = coordinated_sqlite_connect(
                self.path, coordinator=self.authorization_coordinator,
                timeout=5, isolation_level=None)
        else:
            db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=5000")
        return db

    def initialize_schema(self):
        if not self.path.parent.is_dir() or self.path.is_symlink():
            raise RuntimeError("external_oauth_store_parent_invalid")
        old_umask = os.umask(0o077)
        try:
            db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        finally:
            os.umask(old_umask)
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 5:
                raise RuntimeError("external_oauth_schema_newer_than_code")
            if version == 0:
                statements = [
                    """CREATE TABLE oauth_clients(
                      client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL,
                      redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL,
                      active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)))""",
                    """CREATE TABLE oauth_codes(
                      code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL,
                      subject_id TEXT NOT NULL, role TEXT NOT NULL,
                      session_version INTEGER NOT NULL, session_hash TEXT NOT NULL,
                      account_ids TEXT NOT NULL,
                      scope TEXT NOT NULL, redirect_uri TEXT NOT NULL,
                      code_challenge TEXT NOT NULL, code_challenge_method TEXT NOT NULL,
                      expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0,
                      FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id))""",
                    """CREATE TABLE oauth_tokens(
                      token_hash TEXT PRIMARY KEY, token_kind TEXT NOT NULL
                        CHECK(token_kind IN ('access','refresh')),
                      family_id TEXT NOT NULL, client_id TEXT NOT NULL,
                      subject_id TEXT NOT NULL, role TEXT NOT NULL,
                      session_version INTEGER NOT NULL, session_hash TEXT NOT NULL,
                      account_ids TEXT NOT NULL,
                      scope TEXT NOT NULL, expires_at INTEGER NOT NULL,
                      revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
                      replaced_by TEXT, created_at INTEGER NOT NULL,
                      FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id))""",
                    """CREATE TABLE oauth_limits(
                      bucket_hash TEXT PRIMARY KEY, window_started INTEGER NOT NULL,
                      hits INTEGER NOT NULL CHECK(hits >= 0))""",
                    "CREATE INDEX oauth_tokens_family ON oauth_tokens(family_id,token_kind)",
                    "CREATE INDEX oauth_tokens_expiry ON oauth_tokens(expires_at)",
                    "CREATE INDEX oauth_codes_expiry ON oauth_codes(expires_at)",
                    "CREATE INDEX oauth_limits_window ON oauth_limits(window_started)",
                ]
                for statement in statements:
                    db.execute(statement)
                db.execute("PRAGMA user_version=1")
                version = 1
            if version < 2:
                db.execute("CREATE INDEX IF NOT EXISTS oauth_tokens_expiry ON oauth_tokens(expires_at)")
                db.execute("CREATE INDEX IF NOT EXISTS oauth_codes_expiry ON oauth_codes(expires_at)")
                db.execute("CREATE INDEX IF NOT EXISTS oauth_limits_window ON oauth_limits(window_started)")
                db.execute("PRAGMA user_version=2")
                version = 2
            if version < 3:
                db.execute("ALTER TABLE oauth_clients ADD COLUMN last_used_at "
                           "INTEGER NOT NULL DEFAULT 0")
                db.execute("UPDATE oauth_clients SET last_used_at=created_at "
                           "WHERE last_used_at=0")
                db.execute("CREATE INDEX IF NOT EXISTS oauth_clients_last_used "
                           "ON oauth_clients(last_used_at)")
                db.execute("PRAGMA user_version=3")
                version = 3
            if version < 4:
                db.execute("ALTER TABLE oauth_tokens ADD COLUMN authorization_code_hash TEXT")
                db.execute("CREATE INDEX oauth_tokens_authorization_code "
                           "ON oauth_tokens(authorization_code_hash)")
                db.execute("PRAGMA user_version=4")
                version = 4
            if version < 5:
                db.execute("ALTER TABLE oauth_codes ADD COLUMN flow_correlation_id TEXT")
                db.execute("PRAGMA user_version=5")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def allow(self, action: str, source: str, *, limit=30, window=60) -> bool:
        if (not isinstance(action, str) or not action or len(action) > 80
                or not isinstance(source, str) or not source or len(source) > 512
                or type(limit) is not int or limit < 1
                or type(window) is not int or window < 1):
            raise ValueError("oauth_rate_limit_arguments_invalid")
        bucket = hmac.new(self.rate_key, (action + ":" + source).encode(),
                          hashlib.sha256).hexdigest()
        now = int(self.clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._cleanup_in_transaction(db, now)
            row = db.execute("SELECT window_started,hits FROM oauth_limits WHERE bucket_hash=?",
                             (bucket,)).fetchone()
            if row is None or now - row["window_started"] >= window:
                db.execute("INSERT INTO oauth_limits VALUES(?,?,1) ON CONFLICT(bucket_hash) "
                           "DO UPDATE SET window_started=excluded.window_started,hits=1",
                           (bucket, now))
                admitted = True
            elif row["hits"] >= limit:
                admitted = False
            else:
                db.execute("UPDATE oauth_limits SET hits=hits+1 WHERE bucket_hash=?", (bucket,))
                admitted = True
            db.commit()
            return admitted
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _cleanup_in_transaction(self, db, now):
        # Keep codes one day after expiry, token digests 30 days after expiry,
        # and rate buckets for up to 24 hours after the longest allowed window.
        db.execute("DELETE FROM oauth_tokens WHERE expires_at < ? AND "
                   "(revoked=0 OR created_at < ?)",
                   (now - 30 * 86400, now - 30 * 86400))
        db.execute("DELETE FROM oauth_codes WHERE expires_at < ? AND NOT EXISTS "
                   "(SELECT 1 FROM oauth_tokens t WHERE "
                   "t.authorization_code_hash=oauth_codes.code_hash)", (now - 86400,))
        db.execute("DELETE FROM oauth_limits WHERE window_started < ?", (now - 86400,))
        db.execute("UPDATE oauth_clients SET active=0 WHERE active=1 AND last_used_at < ?",
                   (now - 90 * 86400,))
        db.execute("DELETE FROM oauth_clients WHERE active=0 AND last_used_at < ? "
                   "AND NOT EXISTS (SELECT 1 FROM oauth_tokens t "
                   "WHERE t.client_id=oauth_clients.client_id) "
                   "AND NOT EXISTS (SELECT 1 FROM oauth_codes c "
                   "WHERE c.client_id=oauth_clients.client_id)", (now - 90 * 86400,))

    def cleanup(self, *, now=None):
        now = int(self.clock() if now is None else now)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._cleanup_in_transaction(db, now)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def create_client(self, name: str, redirect_uris: list[str]):
        if (not isinstance(name, str) or not name.strip() or len(name) > 120
                or not isinstance(redirect_uris, list) or not 1 <= len(redirect_uris) <= 20
                or any(not _safe_redirect_uri(uri) for uri in redirect_uris)
                or len(set(redirect_uris)) != len(redirect_uris)):
            raise ValueError("client_registration_invalid")
        client_id = secrets.token_urlsafe(24)
        db = self._connect()
        try:
            now = int(self.clock())
            db.execute("INSERT INTO oauth_clients(client_id,client_name,redirect_uris,created_at,"
                       "active,last_used_at) VALUES(?,?,?,?,1,?)",
                       (client_id, name.strip(), json.dumps(redirect_uris), now, now))
        finally:
            db.close()
        return OAuthClient(client_id, name.strip(), tuple(redirect_uris))

    def test_clients(self):
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT client_id,client_name,created_at,last_used_at FROM oauth_clients "
                "WHERE active=1 AND client_name LIKE ? ORDER BY created_at DESC",
                (_TEST_CLIENT_NAME_PREFIX + "%",)).fetchall()
            return [dict(row) for row in rows]
        finally:
            db.close()

    def revoke_test_client(self, client_id: str):
        if (not isinstance(client_id, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{20,64}", client_id) is None):
            return False, False
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT client_name,active FROM oauth_clients "
                             "WHERE client_id=?", (client_id,)).fetchone()
            if row is None or not row["client_name"].startswith(_TEST_CLIENT_NAME_PREFIX):
                db.rollback()
                return False, False
            changed = False
            changed |= db.execute(
                "UPDATE oauth_clients SET active=0 WHERE client_id=? AND active=1",
                (client_id,)).rowcount > 0
            changed |= db.execute(
                "UPDATE oauth_tokens SET revoked=1 WHERE client_id=? AND revoked=0",
                (client_id,)).rowcount > 0
            changed |= db.execute(
                "UPDATE oauth_codes SET consumed=1 WHERE client_id=? AND consumed=0",
                (client_id,)).rowcount > 0
            db.commit()
            return True, changed
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def client(self, client_id):
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM oauth_clients WHERE client_id=? AND active=1",
                             (client_id,)).fetchone() if isinstance(client_id, str) else None
            if row is None:
                inactive = (db.execute("SELECT active FROM oauth_clients WHERE client_id=?",
                                      (client_id,)).fetchone()
                            if isinstance(client_id, str) and client_id else None)
                reason = ("oauth_client_revoked" if inactive is not None
                          else "oauth_client_id_invalid" if not isinstance(client_id, str)
                          or not client_id else "oauth_client_not_registered")
                self._report_client_lookup_failure(client_id, reason)
                return None
            if row and row["last_used_at"] < int(self.clock()) - 90 * 86400:
                db.execute("UPDATE oauth_clients SET active=0 WHERE client_id=?", (client_id,))
                self._report_client_lookup_failure(client_id, "oauth_client_expired")
                return None
            if row:
                db.execute("UPDATE oauth_clients SET last_used_at=? WHERE client_id=? AND active=1",
                           (int(self.clock()), client_id))
            return OAuthClient(row["client_id"], row["client_name"],
                               tuple(json.loads(row["redirect_uris"]))) if row else None
        finally:
            db.close()

    def _report_client_lookup_failure(self, client_id, reason_code):
        reporter = self.client_lookup_diagnostic
        if callable(reporter):
            reporter(client_id, reason_code)

    def client_is_active(self, client_id):
        return self.client(client_id) is not None

    def save_code(self, raw_code, request_, principal):
        params = request_.payload.data
        challenge, method = params.get("code_challenge"), params.get("code_challenge_method")
        if not isinstance(challenge, str) or method != "S256":
            raise ValueError("pkce_s256_required")
        account_ids = principal.account_ids
        flow_correlation_id = _oauth_flow_correlation_id(
            getattr(getattr(request_, "payload", None), "state", None))
        db = self._connect()
        try:
            db.execute("INSERT INTO oauth_codes(code_hash,client_id,subject_id,role,"
                "session_version,session_hash,account_ids,scope,redirect_uri,code_challenge,"
                "code_challenge_method,expires_at,consumed,flow_correlation_id) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,?)", (
                _digest(raw_code), request_.client.client_id, principal.subject_id,
                principal.role, principal.session_version, principal.session_hash,
                json.dumps(account_ids),
                request_.scope, request_.payload.redirect_uri, challenge, method,
                int(self.clock()) + 300, flow_correlation_id))
        finally:
            db.close()
        diagnostic = self.authorization_code_issued_diagnostic
        if callable(diagnostic) and flow_correlation_id:
            diagnostic(flow_correlation_id)

    def flow_correlation_for_code(self, raw_code):
        if not isinstance(raw_code, str) or not 1 <= len(raw_code) <= 8192:
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT flow_correlation_id FROM oauth_codes WHERE code_hash=?",
                             (_digest(raw_code),)).fetchone()
            value = row["flow_correlation_id"] if row else None
            return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) else None
        finally:
            db.close()

    def flow_correlation_for_token(self, raw_token):
        if not isinstance(raw_token, str) or not 1 <= len(raw_token) <= 8192:
            return None
        db = self._connect()
        try:
            row = db.execute(
                "SELECT c.flow_correlation_id FROM oauth_tokens t "
                "LEFT JOIN oauth_codes c ON c.code_hash=t.authorization_code_hash "
                "WHERE t.token_hash=?", (_digest(raw_token),)).fetchone()
            value = row["flow_correlation_id"] if row else None
            return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) else None
        finally:
            db.close()

    def code(self, raw_code, client_id):
        if not isinstance(raw_code, str) or not 1 <= len(raw_code) <= 8192:
            return None
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM oauth_codes WHERE code_hash=? AND client_id=? "
                             "AND consumed=0 AND expires_at>?",
                             (_digest(raw_code), client_id, int(self.clock()))).fetchone()
            item = OAuthCode(row) if row else None
            if item is not None:
                item._raw_code = raw_code
            else:
                self._revoke_code_replay_in_transaction(db, _digest(raw_code), client_id)
            return item
        finally:
            db.close()

    def consume_code(self, raw_code):
        db = self._connect()
        try:
            db.execute("UPDATE oauth_codes SET consumed=1 WHERE code_hash=? AND consumed=0",
                       (_digest(raw_code),))
        finally:
            db.close()

    def _revoke_code_replay_in_transaction(self, db, code_hash, client_id):
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT consumed FROM oauth_codes WHERE code_hash=? AND client_id=?",
                         (code_hash, client_id)).fetchone()
        if row is not None and not row["consumed"]:
            db.commit()
            return False
        if row is not None:
            db.execute("UPDATE oauth_codes SET consumed=2 WHERE code_hash=? AND client_id=?",
                       (code_hash, client_id))
        revoked = db.execute("UPDATE oauth_tokens SET revoked=1 "
                             "WHERE authorization_code_hash=?", (code_hash,)).rowcount
        replay = bool(row and row["consumed"]) or revoked > 0
        db.commit()
        if replay and callable(self.authorization_code_reuse_audit):
            self.authorization_code_reuse_audit(client_id)
        return replay

    def claim_authorization_code(self, raw_code, client_id):
        if (not isinstance(raw_code, str) or not 1 <= len(raw_code) <= 8192
                or not isinstance(client_id, str) or not client_id):
            return None
        code_hash = _digest(raw_code)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE oauth_codes SET consumed=1 WHERE code_hash=? "
                "AND client_id=? AND consumed=0 AND expires_at>?",
                (code_hash, client_id, int(self.clock()))).rowcount
            if changed == 1:
                db.commit()
                return code_hash
            row = db.execute("SELECT consumed FROM oauth_codes WHERE code_hash=? AND client_id=?",
                             (code_hash, client_id)).fetchone()
            replay = bool(row and row["consumed"])
            if row is None:
                replay = db.execute("UPDATE oauth_tokens SET revoked=1 "
                    "WHERE authorization_code_hash=?", (code_hash,)).rowcount > 0
            elif replay:
                db.execute("UPDATE oauth_codes SET consumed=2 WHERE code_hash=? AND client_id=?",
                           (code_hash, client_id))
                db.execute("UPDATE oauth_tokens SET revoked=1 WHERE authorization_code_hash=?",
                           (code_hash,))
            db.commit()
            if replay and callable(self.authorization_code_reuse_audit):
                self.authorization_code_reuse_audit(client_id)
            return None
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def save_token(self, token: dict, client, principal, old_refresh=None,
                   authorization_code_hash=None):
        now = int(self.clock())
        if old_refresh is not None and not isinstance(token.get("refresh_token"), str):
            raise RuntimeError("external_oauth_refresh_rotation_missing_replacement")
        family = principal.family_id or secrets.token_urlsafe(24)
        if token.get("refresh_token"):
            family = principal.family_id or family
        expires = now + int(token.get("expires_in", 600))
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            if authorization_code_hash is not None:
                code = db.execute("SELECT consumed FROM oauth_codes WHERE code_hash=?",
                                  (authorization_code_hash,)).fetchone()
                if code is None or code["consumed"] != 1:
                    db.execute("UPDATE oauth_tokens SET revoked=1 "
                               "WHERE authorization_code_hash=?", (authorization_code_hash,))
                    db.commit()
                    raise _AuthorizationCodeReplay()
            if old_refresh is not None:
                current = db.execute("SELECT revoked,family_id,expires_at,authorization_code_hash "
                    "FROM oauth_tokens "
                    "WHERE token_hash=? AND token_kind='refresh'",
                    (old_refresh.token_hash,)).fetchone()
                if (current is None or current["revoked"]
                        or current["expires_at"] <= now):
                    if current is not None:
                        db.execute("UPDATE oauth_tokens SET revoked=1 WHERE family_id=?",
                                   (current["family_id"],))
                    else:
                        db.execute("UPDATE oauth_tokens SET revoked=1 WHERE family_id=?",
                                   (old_refresh.family_id,))
                    db.commit()
                    raise _RefreshReplay()
                if authorization_code_hash is None:
                    authorization_code_hash = current["authorization_code_hash"]
            if token.get("access_token"):
                db.execute("INSERT INTO oauth_tokens(token_hash,token_kind,family_id,client_id,"
                    "subject_id,role,session_version,session_hash,account_ids,scope,expires_at,"
                    "revoked,replaced_by,created_at,authorization_code_hash) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,0,NULL,?,?)", (
                    _digest(token["access_token"]), "access", family, client.client_id,
                    principal.subject_id, principal.role, principal.session_version,
                    principal.session_hash, json.dumps(principal.account_ids),
                    token.get("scope", ""), expires, now, authorization_code_hash))
            if token.get("refresh_token"):
                db.execute("INSERT INTO oauth_tokens(token_hash,token_kind,family_id,client_id,"
                    "subject_id,role,session_version,session_hash,account_ids,scope,expires_at,"
                    "revoked,replaced_by,created_at,authorization_code_hash) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,0,NULL,?,?)", (
                    _digest(token["refresh_token"]), "refresh", family, client.client_id,
                    principal.subject_id, principal.role, principal.session_version,
                    principal.session_hash, json.dumps(principal.account_ids),
                    token.get("scope", ""),
                    now + 30 * 86400, now, authorization_code_hash))
            if old_refresh is not None:
                changed = db.execute("UPDATE oauth_tokens SET revoked=1,replaced_by=? "
                    "WHERE token_hash=? AND token_kind='refresh' AND revoked=0 "
                    "AND expires_at>?",
                    (_digest(token["refresh_token"]), old_refresh.token_hash, now)).rowcount
                if changed != 1:
                    db.execute("UPDATE oauth_tokens SET revoked=1 WHERE family_id=?",
                               (family,))
                    db.commit()
                    raise _RefreshReplay()
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        if getattr(principal, "family_id", None) is None:
            principal.family_id = family

    def token(self, raw_token, kind=None):
        if not isinstance(raw_token, str) or not 1 <= len(raw_token) <= 8192:
            return None
        db = self._connect()
        try:
            sql = ("SELECT t.*,c.flow_correlation_id FROM oauth_tokens t "
                   "LEFT JOIN oauth_codes c ON c.code_hash=t.authorization_code_hash "
                   "WHERE t.token_hash=?")
            args: tuple[Any, ...] = (_digest(raw_token),)
            if kind:
                sql += " AND token_kind=?"
                args += (kind,)
            row = db.execute(sql, args).fetchone()
            return OAuthToken(row) if row else None
        finally:
            db.close()

    def refresh_token(self, raw_token):
        item = self.token(raw_token, "refresh")
        if item and item.revoked:
            self.revoke_family(item.family_id, "refresh_reuse")
        return item

    def revoke_family(self, family_id, reason="revoked"):
        db = self._connect()
        try:
            row = db.execute("SELECT client_id FROM oauth_tokens WHERE family_id=? LIMIT 1",
                             (family_id,)).fetchone()
            db.execute("UPDATE oauth_tokens SET revoked=1 WHERE family_id=?", (family_id,))
        finally:
            db.close()
        if row and callable(self.assistant_action_family_revoker):
            self.assistant_action_family_revoker(family_id, row["client_id"])
        if reason == "refresh_reuse" and callable(self.refresh_reuse_audit):
            self.refresh_reuse_audit(row["client_id"] if row else None)

    def family_is_active(self, family_id, client_id):
        """Revalidate an OAuth family without exposing token material."""
        if (not isinstance(family_id, str) or not family_id
                or not isinstance(client_id, str) or not client_id):
            return False
        now = int(self.clock())
        db = self._connect()
        try:
            row = db.execute("""SELECT 1 FROM oauth_tokens
                WHERE family_id=? AND client_id=? AND revoked=0 AND expires_at>?
                LIMIT 1""", (family_id, client_id, now)).fetchone()
            return row is not None and self.client_is_active(client_id)
        finally:
            db.close()

    def active_families_for_subject(self, subject_id, role, session_version):
        """Return minimal active OAuth family context for the signed-in Core UI."""
        if (not isinstance(subject_id, str) or not subject_id
                or role not in {"client", "superadmin"}
                or type(session_version) is not int or session_version < 0):
            return ()
        db = self._connect()
        try:
            rows = db.execute("""SELECT t.family_id,t.client_id,c.client_name,c.redirect_uris,
                t.subject_id,t.role,t.session_version,t.session_hash,t.account_ids,
                t.scope,MAX(t.expires_at) AS expires_at
                FROM oauth_tokens t JOIN oauth_clients c ON c.client_id=t.client_id
                WHERE t.subject_id=? AND t.role=? AND t.session_version=?
                  AND t.revoked=0 AND t.expires_at>? AND c.active=1
                GROUP BY t.family_id,t.client_id,t.subject_id,t.role,
                  t.session_version,t.session_hash,t.account_ids,t.scope
                ORDER BY c.client_name COLLATE NOCASE,t.family_id""",
                (subject_id, role, session_version, int(self.clock()))).fetchall()
            return tuple({
                "family_id": row["family_id"], "client_id": row["client_id"],
                "client_name": row["client_name"], "subject_id": row["subject_id"],
                "redirect_uris": tuple(json.loads(row["redirect_uris"])),
                "role": row["role"], "session_version": row["session_version"],
                "session_hash": row["session_hash"],
                "account_ids": tuple(json.loads(row["account_ids"])),
                "scope": row["scope"], "expires_at": row["expires_at"],
            } for row in rows)
        finally:
            db.close()

    def revoke_token(self, raw_token):
        item = self.token(raw_token)
        if item:
            self.revoke_family(item.family_id)
        return item

    def rotate_refresh(self, item, new_refresh):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT revoked FROM oauth_tokens WHERE token_hash=?",
                                 (item.token_hash,)).fetchone()
            if current is None or current["revoked"]:
                db.execute("UPDATE oauth_tokens SET revoked=1 WHERE family_id=?",
                           (item.family_id,))
                db.commit()
                return False
            db.execute("UPDATE oauth_tokens SET revoked=1,replaced_by=? WHERE token_hash=?",
                       (_digest(new_refresh), item.token_hash))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


@dataclass
class OAuthPrincipal:
    subject_id: str
    role: str
    session_version: int
    session_hash: str
    account_ids: tuple[str, ...]
    family_id: str | None = None
    user_id: str = ""
    flow_correlation_id: str | None = None

    def __post_init__(self):
        self.user_id = self.subject_id


class OAuthClient:
    token_endpoint_auth_method = "none"
    response_types = ("code",)
    grant_types = ("authorization_code", "refresh_token")
    client_secret = None

    def __init__(self, client_id, name, redirect_uris):
        self.client_id, self.name, self.redirect_uris = client_id, name, redirect_uris

    def get_client_id(self): return self.client_id
    def get_default_redirect_uri(self): return self.redirect_uris[0] if len(self.redirect_uris) == 1 else None
    def get_allowed_scope(self, scope):
        requested = set((scope or "mcp:read").split())
        return " ".join(sorted(requested & _SCOPES)) if requested <= _SCOPES else None
    def check_redirect_uri(self, uri): return uri in self.redirect_uris
    def check_client_secret(self, secret): return False
    def check_endpoint_auth_method(self, method, endpoint): return method == "none"
    def check_response_type(self, value): return value == "code"
    def check_grant_type(self, value): return value in self.grant_types


class OAuthCode:
    def __init__(self, row):
        self.row = dict(row)
        self.code_challenge = self.row["code_challenge"]
        self.code_challenge_method = self.row["code_challenge_method"]
    def get_scope(self): return self.row["scope"]
    def get_redirect_uri(self): return self.row["redirect_uri"]
    def get_client_id(self): return self.row["client_id"]
    def check_client(self, client): return self.row["client_id"] == client.client_id
    def is_expired(self): return self.row["expires_at"] <= _now()
    @property
    def principal(self):
        return OAuthPrincipal(self.row["subject_id"], self.row["role"],
                              self.row["session_version"], self.row["session_hash"],
                              tuple(json.loads(self.row["account_ids"])),
                              flow_correlation_id=self.row.get("flow_correlation_id"))


class OAuthToken:
    def __init__(self, row):
        self.row = dict(row)
        self.token_hash = self.row["token_hash"]
        self.family_id = self.row["family_id"]
        self.revoked = bool(self.row["revoked"])
        self.client_id = self.row["client_id"]
    def get_scope(self): return self.row["scope"]
    def check_client(self, client): return self.client_id == client.client_id
    def is_expired(self): return self.row["expires_at"] <= _now()
    @property
    def principal(self):
        return OAuthPrincipal(self.row["subject_id"], self.row["role"],
                              self.row["session_version"], self.row["session_hash"],
                              tuple(json.loads(self.row["account_ids"])), self.family_id,
                              flow_correlation_id=self.row.get("flow_correlation_id"))


class CodeGrantMixin:
    TOKEN_ENDPOINT_AUTH_METHODS = ["none"]

    def save_authorization_code(self, code, request_):
        self.oauth_store.save_code(code, request_, request_.user)

    def query_authorization_code(self, code, client):
        return self.oauth_store.code(code, client.client_id)

    def delete_authorization_code(self, authorization_code):
        self.oauth_store.consume_code(authorization_code._raw_code)

    def authenticate_user(self, authorization_code):
        return authorization_code.principal


@dataclass(frozen=True)
class _RequestPrincipal:
    identity: Identity
    session_version: int
    session_hash: str
    account_ids: tuple[str, ...]
    client_id: str
    scope: str
    expires_at: int
    family_id: str
    flow_correlation_id: str | None = None

    @property
    def subject_id(self): return self.identity.subject_id
    @property
    def role(self): return self.identity.role


class _ExternalIdentityService:
    def current_identity(self):
        lease = _OAUTH_ACTION_LEASE.get()
        if lease is not None:
            principal = _OAUTH_PRINCIPAL.get()
            if (not lease.active or principal != lease.principal
                    or lease.client.access_account_id not in principal.account_ids):
                return None
            identity = principal.identity
            if identity.role == "client":
                return Identity(identity.subject_id, lease.client.access_account_id,
                                identity.role, True)
            return identity
        principal = _OAUTH_PRINCIPAL.get()
        if principal is None:
            return None
        return principal.identity


class _ExternalClientContext:
    def __call__(self):
        lease = _OAUTH_ACTION_LEASE.get()
        if lease is not None:
            principal = _OAUTH_PRINCIPAL.get()
            if (not lease.active or principal != lease.principal
                    or lease.client.access_account_id not in principal.account_ids):
                return None
            return lease.client
        principal = _OAUTH_PRINCIPAL.get()
        if principal is None or principal.identity.role != "client" or not principal.identity.account_id:
            return None
        return ClientContext(principal.identity.account_id, principal.identity.account_id)


class _ExternalAuthorization:
    """Revalidate external identities through the canonical Core policy/store."""

    def __init__(self, administration, local_authorization, plugin_manager):
        self.administration = administration
        self.local_authorization = local_authorization
        self.plugin_manager = plugin_manager

    def authorize(self, request_):
        principal = _OAUTH_PRINCIPAL.get()
        if principal is None or request_.identity.authenticated is not True:
            from .contracts import AuthorizationDecision
            return AuthorizationDecision(False, "identity_not_current")
        lease = _OAUTH_ACTION_LEASE.get()
        if lease is not None and (
                not lease.active or principal != lease.principal
                or request_.client != lease.client):
            from .contracts import AuthorizationDecision
            return AuthorizationDecision(False, "assistant_action_lease_expired")
        identity = principal.identity
        same_principal = request_.identity == identity
        if identity.role == "client":
            same_principal = (
                request_.identity.subject_id == identity.subject_id
                and request_.identity.role == identity.role
                and request_.identity.authenticated is True
                and (request_.identity.account_id is None
                     or request_.identity.account_id in principal.account_ids)
            )
        if not same_principal:
            from .contracts import AuthorizationDecision
            return AuthorizationDecision(False, "identity_not_current")
        context_account = (request_.client.access_account_id
                           if request_.client is not None else identity.account_id)
        global_admin_request = (
            identity.role == "superadmin" and request_.client is None
            and context_account is None)
        if not global_admin_request and context_account not in principal.account_ids:
            from .contracts import AuthorizationDecision
            return AuthorizationDecision(False, "account_not_consented")
        if (identity.role == "client" and request_.client is not None
                and request_.identity.account_id != context_account):
            from .contracts import AuthorizationDecision
            return AuthorizationDecision(False, "account_context_mismatch")
        if identity.role == "superadmin":
            method = getattr(self.local_authorization, "authorize_admin_subject", None)
            if not callable(method):
                from .contracts import AuthorizationDecision
                return AuthorizationDecision(False, "admin_authorization_unavailable")
            return method(identity.subject_id, principal.session_version, request_)
        scoped_identity = request_.identity
        if scoped_identity.role != "client" or not scoped_identity.account_id:
            from .contracts import AuthorizationDecision
            return AuthorizationDecision(False, "permission_denied")
        manager = self.plugin_manager
        if (request_.permission not in getattr(manager, "permissions", ())
                and request_.permission != "core:authenticated"):
            from .contracts import AuthorizationDecision
            return AuthorizationDecision(False, "plugin_permission_unavailable")
        try:
            allowed = self.administration.has_permission(
                scoped_identity.subject_id, scoped_identity.account_id,
                request_.permission, request_.resource_id)
        except Exception:
            allowed = False
        from .contracts import AuthorizationDecision
        return AuthorizationDecision(bool(allowed), "granted" if allowed else "permission_denied")


class MCPReadAdapter:
    """Bounded read-only MCP operations over composed Core services."""

    def __init__(self, *, oauth_store, store, auth_store, local_authorization, plugin_manager,
                 resource_registry, account_directory, oauth_account_resolver,
                 account_context, audit, resource_authorization=None,
                 authorization_coordinator=None):
        self.oauth_store = oauth_store
        self.store, self.auth_store = store, auth_store
        self.local_authorization, self.plugin_manager = local_authorization, plugin_manager
        self.resource_registry, self.account_directory = resource_registry, account_directory
        self.oauth_account_resolver = oauth_account_resolver
        self.account_context, self.audit = account_context, audit
        self.resource_authorization = resource_authorization
        self.authorization_coordinator = authorization_coordinator
        self.identity_service = _ExternalIdentityService()
        self.client_context = _ExternalClientContext()
        self.authorization = _ExternalAuthorization(store, local_authorization,
                                                     plugin_manager)
        self.resource_view = self._resource_view()
        self.action_store = None
        self.action_runtime = None

    def configure_action_runtime(self, root, action_store_key, *,
                                 authorization_coordinator=None,
                                 core_customer_create_policy=None):
        """Compose the protocol-neutral action runtime from current host services."""
        from .assistant_action_runtime import AssistantActionRuntime
        from .assistant_action_store import SQLiteActionStateStore
        from .assistant_actions import AssistantActionBroker

        if authorization_coordinator is None:
            authorization_coordinator = self.authorization_coordinator

        if not isinstance(action_store_key, bytes) or len(action_store_key) != 32:
            raise ValueError("assistant_action_store_key_invalid")
        self.action_store = SQLiteActionStateStore(
            Path(root) / "assistant-action-state.sqlite3", key=action_store_key)
        self.action_store.initialize_schema()
        reconciled = self.action_store.reconcile_stale_executions()
        if reconciled:
            try:
                self.audit.emit("assistant_action_stale_executions_quarantined", {
                    "count": reconciled,
                    "reason_code": "execution_lease_expired",
                })
            except Exception:
                raise RuntimeError("assistant_action_audit_unavailable") from None

        from .assistant_core_actions import build_core_customer_actions
        core_actions = build_core_customer_actions(
            self.store, self.plugin_manager,
            create_policy=core_customer_create_policy)
        core_action_ids = frozenset(core_actions)

        def action_resource_check(action, resource_type, resource_id, context):
            if not isinstance(context, ClientContext):
                return False
            view = self._action_resource_view(action)
            try:
                with _oauth_action_lease(_OAUTH_PRINCIPAL.get(), context, action.id):
                    resource = view.get(resource_id, permission=action.capability, context=context)
                    return resource is not None and resource.type == resource_type
            except Exception:
                return False

        def action_resources(action, context):
            if not isinstance(context, ClientContext):
                return ()
            view = self._action_resource_view(action)
            try:
                with _oauth_action_lease(_OAUTH_PRINCIPAL.get(), context, action.id):
                    resources = view.discover(action.resource_type,
                        permission=action.capability, context=context)
                    return tuple(item.id for item in resources)
            except Exception:
                return ()

        def action_resource_revision(action, resource_id, context):
            if not isinstance(context, ClientContext):
                return None
            view = self._action_resource_view(action)
            try:
                with _oauth_action_lease(_OAUTH_PRINCIPAL.get(), context, action.id):
                    resource = view.get(resource_id, permission=action.capability, context=context)
                    return str(resource.revision) if resource is not None else None
            except Exception:
                return None

        def availability(action, context):
            if action.id in core_action_ids:
                return context is None
            plugin_id = action.id.split(".", 1)[0]
            source = self.plugin_manager.sources.get(plugin_id)
            if (source is None or self.plugin_manager.states.get(plugin_id) != "enabled"
                    or action.id not in self.plugin_manager.assistant_action_handlers):
                return False
            if action.service is None:
                return True
            if action.service not in source.manifest.services or not isinstance(context, ClientContext):
                return False
            service_id = self.store.resource_service_id_for_key(
                context.access_account_id, action.service, plugin_id)
            return (isinstance(service_id, str)
                    and self.store.resource_service_is_active(
                        context.access_account_id, service_id, plugin_id))

        def account_context(principal, account_id):
            if account_id not in principal.account_ids or self.store.account_is_active(account_id) is not True:
                return None
            if principal.identity.role == "superadmin":
                return self._resolve_admin_context(account_id)
            if principal.identity.role != "client":
                return None
            try:
                contexts = self.store.client_contexts(principal.identity.subject_id)
            except Exception:
                return None
            if any(row.get("account_id", row.get("id")) == account_id for row in contexts):
                return ClientContext(account_id, account_id)
            return None

        def oauth_active_account(principal):
            if (principal.client_id is None or principal.oauth_family_id is None
                    or principal.session_version is None or principal.oauth_scopes is None):
                return None
            selected = self.action_store.selected_oauth_account_context(
                family_id=principal.oauth_family_id, client_id=principal.client_id,
                actor_id=principal.identity.subject_id,
                session_version=principal.session_version,
                require_audit=principal.identity.role == "superadmin")
            if (selected is None and principal.identity.role == "client"
                    and len(principal.account_ids) == 1):
                selected = principal.account_ids[0]
            if selected not in principal.account_ids:
                return None
            if not self.oauth_store.family_is_active(
                    principal.oauth_family_id, principal.client_id):
                return None
            if account_context(principal, selected) is None:
                return None
            return selected

        def action_handler_context(action, principal, client):
            """Expose only the live, broker-selected account during plugin dispatch."""
            if not isinstance(client, ClientContext):
                raise PermissionError("assistant_action_account_context_required")
            live = self.action_runtime.broker._principal()
            if live != principal:
                raise PermissionError("assistant_action_identity_changed")
            request_principal = _OAUTH_PRINCIPAL.get()
            if (request_principal is None
                    or request_principal.identity != live.identity
                    or request_principal.client_id != live.client_id
                    or request_principal.family_id != live.oauth_family_id
                    or request_principal.session_version != live.session_version
                    or request_principal.account_ids != live.account_ids
                    or frozenset(request_principal.scope.split()) != live.oauth_scopes):
                raise PermissionError("assistant_action_request_identity_changed")
            selected = self.action_runtime.broker._context_for_action(action, live)
            if selected != client or selected.access_account_id not in live.account_ids:
                raise PermissionError("assistant_action_account_context_changed")
            account_id = selected.access_account_id
            if self.store.account_is_active(account_id) is not True:
                raise PermissionError("assistant_action_account_unavailable")
            return _oauth_action_lease(request_principal, selected, action.id)

        def superadmin_action_authorizer(action, principal, client, resource_id=None):
            provider = self.resource_authorization
            if provider is None or principal is None:
                return False
            return provider.revalidate_assistant_action_grant(
                principal=principal, action=action, client_context=client,
                resource_id=resource_id) is True

        def superadmin_action_preflight(action, principal, client, resource_id=None):
            """Allow proposal/confirmation UX without granting execution authority."""
            provider = self.resource_authorization
            if (provider is None or principal is None or client is None
                    or principal.client_id is None
                    or principal.oauth_family_id is None
                    or principal.session_version is None
                    or principal.oauth_scopes is None):
                return False
            return provider.preflight_assistant_action_grant(
                identity=principal.identity, client_context=client,
                action=action, account_id=client.access_account_id,
                resource_id=resource_id, client_id=principal.client_id,
                family_id=principal.oauth_family_id,
                account_ids=principal.account_ids,
                oauth_scopes=principal.oauth_scopes,
                session_version=principal.session_version) is True

        def superadmin_action_targets_authorizer(action, principal, client, resource_id,
                                                 targets, request_digest, idempotency_key):
            provider = self.resource_authorization
            return bool(provider is not None and principal is not None
                        and provider.revalidate_assistant_action_target_grant(
                            principal=principal, action=action, client_context=client,
                            targets=targets, request_digest=request_digest,
                            idempotency_key=idempotency_key) is True)

        oauth_context = lambda: ({
            "client_id": principal.client_id,
            "scopes": principal.scope.split(),
            "session_version": principal.session_version,
            "account_ids": list(principal.account_ids),
            "family_id": principal.family_id,
        } if (principal := _OAUTH_PRINCIPAL.get()) is not None else None)
        audit_reference = lambda value: hmac.new(
            action_store_key, b"47flare-assistant-action-audit-v1\0" +
            value.encode("utf-8", "strict"), hashlib.sha256).hexdigest()
        host_receipt_resolvers = {}
        host_command_factories = {}
        resource_registry = self.resource_registry
        provider = self.resource_authorization
        if (provider is not None
                and callable(getattr(resource_registry,
                                    "build_host_account_edge_handoff", None))
                and callable(getattr(resource_registry,
                                    "host_account_edge_command", None))
                and callable(getattr(resource_registry,
                                    "resolve_host_account_edge_receipt", None))):
            from .assistant_actions import parse_assistant_action
            for action_id, metadata in getattr(
                    self.plugin_manager, "assistant_actions", {}).items():
                plugin_id = action_id.split(".", 1)[0]
                source = getattr(self.plugin_manager, "sources", {}).get(plugin_id)
                if source is None:
                    continue
                try:
                    action = parse_assistant_action(
                        metadata, plugin_id=plugin_id,
                        plugin_permissions=source.manifest.permissions,
                        plugin_resource_types=tuple(item.get("id") for item in
                            source.manifest.resource_types))
                    target_policy = provider.assistant_action_target_binding(action)
                    policy_revision = provider.assistant_action_policy_revision(action)
                except Exception:
                    continue
                if target_policy is None or not isinstance(policy_revision, str):
                    continue

                def receipt_resolver(*, command_id, binding_digest,
                                     action=action, revision=policy_revision):
                    return resource_registry.resolve_host_account_edge_receipt(
                        command_id=command_id, binding_digest=binding_digest,
                        action_id=action.id, action_version=action.version,
                        policy_revision=revision)

                def command_factory(*, action=action, target_policy=target_policy,
                                    revision=policy_revision, **values):
                    current_principal = values.get("principal")
                    current_client = values.get("client")
                    targets = values.get("authorized_targets")
                    command_id = values.get("command_id")
                    binding_digest = values.get("binding_digest")
                    confirmation_resource_revision = values.get(
                        "confirmation_resource_revision")
                    parameters = values.get("parameters")
                    idempotency_key = values.get("idempotency_key")
                    correlation_id = values.get("correlation_id")
                    request_digest = values.get("request_digest")
                    if (current_principal is None or not isinstance(current_client, ClientContext)
                            or targets is None
                            or not isinstance(command_id, str)
                            or not isinstance(binding_digest, str)
                            or not isinstance(parameters, dict)
                            or not isinstance(idempotency_key, str)
                            or not isinstance(correlation_id, str)
                            or not isinstance(request_digest, str)):
                        raise ValueError("edge_command_context_invalid")
                    scope_digest = hashlib.sha256(" ".join(sorted(
                        current_principal.oauth_scopes or ())).encode()).hexdigest()
                    handoff = resource_registry.build_host_account_edge_handoff(
                        action=action, parameters=parameters,
                        authorized_targets=targets, command_id=command_id,
                        binding_digest=binding_digest, policy_revision=revision,
                        confirmation_resource_revision=confirmation_resource_revision,
                        target_policy=target_policy, payload_digest=request_digest,
                        idempotency_key_ref=audit_reference(idempotency_key),
                        scope_digest=scope_digest,
                        resource_revision=action_resource_revision(
                            action, values.get("resource_id"), current_client),
                        authorization_ref=audit_reference("authorization:" + command_id),
                        actor_ref=audit_reference(current_principal.identity.subject_id),
                        client_ref=audit_reference(current_principal.client_id or ""),
                        family_ref=audit_reference(current_principal.oauth_family_id or ""),
                        correlation_id=correlation_id,
                        source_account_ref=audit_reference(
                            targets.for_slot("source").account_id),
                        destination_account_ref=audit_reference(
                            targets.for_slot("destination").account_id),
                        resource_ref=audit_reference(
                            targets.for_slot("source").resource_id))

                    def authorize_exact(received):
                        if received != handoff:
                            return False
                        try:
                            broker = self.action_runtime.broker
                            live_principal = broker._principal()
                            live_client = broker._context_for_action(action, live_principal)
                            return (live_client == current_client
                                and provider.assistant_action_policy_revision(action) == revision
                                and provider.revalidate_assistant_action_target_grant(
                                    principal=live_principal, action=action,
                                    client_context=live_client, targets=targets,
                                    request_digest=request_digest,
                                    idempotency_key=idempotency_key) is True)
                        except Exception:
                            return False

                    def relation_exact(received):
                        try:
                            return bool(received == handoff
                                and received.relation_type == target_policy.relation_type
                                and provider.assistant_action_target_binding(action)
                                    == target_policy
                                and provider.assistant_action_policy_revision(action)
                                    == revision)
                        except Exception:
                            return False

                    return resource_registry.host_account_edge_command(
                        handoff, authorizer=authorize_exact,
                        relation_is_allowed=relation_exact)

                host_receipt_resolvers[action_id] = receipt_resolver
                host_command_factories[action_id] = command_factory
        def action_confirmation_policy(action):
            registration = core_actions.get(action.id)
            if registration is not None and registration.confirmation_policy is not None:
                return registration.confirmation_policy
            resolver = getattr(self.resource_authorization,
                               "assistant_action_confirmation_policy", None)
            return resolver(action) if callable(resolver) else None

        broker = AssistantActionBroker.from_manager(
            self.plugin_manager,
            core_actions=core_actions,
            identity=self.identity_service.current_identity,
            client_context=self.client_context,
            authorization=self.authorization,
            audit=self.audit,
            confirmation_store=self.action_store,
            resource_check=action_resource_check,
            resources_for_action=action_resources,
            availability_check=availability,
            audit_reference=audit_reference,
            oauth_context=oauth_context,
            oauth_family_is_active=self.oauth_store.family_is_active,
            authorization_coordinator=authorization_coordinator,
            oauth_account_context=account_context,
            oauth_active_account=oauth_active_account,
            superadmin_action_authorizer=superadmin_action_authorizer,
            superadmin_action_preflight=superadmin_action_preflight,
            superadmin_action_targets_authorizer=superadmin_action_targets_authorizer,
            authorization_claim_policy_revision=(
                getattr(self.resource_authorization,
                        "assistant_action_policy_revision", None)),
            confirmation_policy=action_confirmation_policy,
            host_receipt_resolvers=host_receipt_resolvers,
            host_command_factories=host_command_factories,
            handler_context_scope=action_handler_context,
            resource_revision=action_resource_revision,
            require_durable_ledger=True)
        self.action_runtime = AssistantActionRuntime(broker)

    def _action_resource_view(self, action):
        from types import SimpleNamespace
        plugin_id = action.id.split(".", 1)[0]
        source = self.plugin_manager.sources.get(plugin_id)
        if source is None or self.plugin_manager.states.get(plugin_id) != "enabled":
            raise RuntimeError("assistant_action_plugin_unavailable")
        # The broker's action view is narrower than both the MCP-wide reader
        # and the plugin's general Registry view: it can inspect only the exact
        # resource type bound to this action. Cross-plugin types must also be
        # present in this consumer's host-owned read allowlist.
        resource_type = getattr(action, "resource_type", None)
        own_types = {item["id"] for item in source.manifest.resource_types}
        approved_types = set(getattr(source, "resource_read_types", ()))
        if resource_type is None:
            readable_types = set()
        elif resource_type in own_types or resource_type in approved_types:
            readable_types = {resource_type}
        else:
            raise RuntimeError("assistant_action_resource_type_not_approved")
        # A plugin may inspect its own declared resource type by default, but
        # type names are not globally unique provider identities. Only the
        # host-owned allowlist opens that type across providers.
        readable_providers = (None if resource_type in approved_types
                              else (plugin_id,))
        # The broker currently needs only get/discover/revision for the bound
        # source resource. Relation traversal is not part of this view.
        readable_relations = set()

        types_by_id = {}
        relations_by_id = {}
        for provider_id, provider_source in self.plugin_manager.sources.items():
            if self.plugin_manager.states.get(provider_id) != "enabled":
                continue
            if (readable_providers is not None
                    and provider_id not in readable_providers):
                continue
            for item in provider_source.manifest.resource_types:
                if item["id"] not in readable_types:
                    continue
                previous = types_by_id.get(item["id"])
                if previous is not None and previous != item:
                    raise RuntimeError("mcp_resource_type_conflict")
                types_by_id[item["id"]] = item
        if not readable_types.issubset(types_by_id):
            raise RuntimeError("assistant_action_resource_schema_unavailable")
        manifest = SimpleNamespace(
            name=plugin_id,
            permissions=source.manifest.permissions,
            services=source.manifest.services,
            resource_types=tuple(types_by_id.values()),
            resource_relations=tuple(relations_by_id.values()))
        return self.resource_registry.for_plugin(
            plugin_id, manifest, readable_types=tuple(sorted(readable_types)),
            readable_relations=tuple(sorted(readable_relations)), identity=self.identity_service,
            client_context=self.client_context, authorization=self.authorization,
            active_plugin=lambda name: self.plugin_manager.states.get(name) == "enabled",
            account_context_resolver=self._resolve_admin_context,
            readable_providers=readable_providers)

    def _resource_view(self):
        from types import SimpleNamespace
        sources = [source for key, source in self.plugin_manager.sources.items()
                   if self.plugin_manager.states.get(key) == "enabled"]
        types_by_id, relations_by_id, readable_types, readable_relations, permissions = {}, {}, set(), set(), set()
        for source in sources:
            source_read_types = frozenset(source.resource_read_types)
            source_read_relations = frozenset(source.resource_read_relations)
            for item in source.manifest.resource_types:
                # The MCP projection is a reader, not another provider. Only
                # host-approved discovery declarations participate in its
                # merged registry view; unrelated provider schemas may reuse a
                # canonical type ID with provider-specific metadata.
                if item["id"] not in source_read_types:
                    continue
                previous = types_by_id.get(item["id"])
                if previous is not None and previous != item:
                    raise RuntimeError("mcp_resource_type_conflict")
                types_by_id[item["id"]] = item
            for item in source.manifest.resource_relations:
                if item["id"] not in source_read_relations:
                    continue
                previous = relations_by_id.get(item["id"])
                if previous is not None and previous != item:
                    raise RuntimeError("mcp_resource_relation_conflict")
                relations_by_id[item["id"]] = item
            readable_types.update(source_read_types)
            readable_relations.update(source_read_relations)
            permissions.update(source.manifest.permissions)
        if not readable_types:
            # The Core server inventory is declared by the host registry and
            # remains protected by the same `servers:view` authorization.
            types_by_id["core.server"] = {"id": "core.server", "version": "1.0.0",
                                           "metadata": {}}
            readable_types.add("core.server")
            permissions.add("servers:view")
        manifest = SimpleNamespace(name="core", permissions=tuple(sorted(permissions)),
                                   resource_types=tuple(types_by_id.values()),
                                   resource_relations=tuple(relations_by_id.values()),
                                   services=())
        return self.resource_registry.for_plugin(
            "core", manifest, readable_types=tuple(sorted(readable_types)),
            readable_relations=tuple(sorted(readable_relations)),
            identity=self.identity_service, client_context=self.client_context,
            authorization=self.authorization,
            active_plugin=lambda plugin_id: plugin_id == "core" or
                self.plugin_manager.states.get(plugin_id) == "enabled",
            account_context_resolver=self._resolve_admin_context)

    def _resolve_admin_context(self, account_id):
        principal = _OAUTH_PRINCIPAL.get()
        if (principal is None or principal.identity.role != "superadmin"
                or account_id not in principal.account_ids
                or self.store.account_is_active(account_id) is not True):
            return None
        from .contracts import AuthorizationRequest, AuthorizationDecision
        request_ = AuthorizationRequest(principal.identity, "admin:accounts:view",
                                        client=ClientContext(account_id, account_id, True),
                                        resource_id=account_id, resource_type="account")
        result = self.local_authorization.authorize_admin_subject(
            principal.identity.subject_id, principal.session_version, request_)
        if getattr(result, "allowed", False) is not True:
            return None
        return ClientContext(account_id, account_id, True)

    def _live_principal(self, token_row):
        if (token_row is None or token_row.revoked or token_row.is_expired()
                or not self.oauth_store.client_is_active(token_row.client_id)):
            return None
        subject_id, role = token_row.row["subject_id"], token_row.row["role"]
        version = token_row.row["session_version"]
        if role == "superadmin":
            admin = self.auth_store.get_active_admin(subject_id)
            if not admin or admin["session_version"] != version:
                return None
            return _RequestPrincipal(Identity(subject_id, None, role, True), version,
                                     token_row.row["session_hash"],
                                     tuple(json.loads(token_row.row["account_ids"])),
                                     token_row.client_id, token_row.row["scope"],
                                     token_row.row["expires_at"], token_row.family_id,
                                     token_row.row.get("flow_correlation_id"))
        if role != "client":
            return None
        if (self.store.client_identity(subject_id, version) is None
                or not self.store.validate_client_session_hash(
                    subject_id, version, token_row.row["session_hash"],
                    max_age_seconds=4 * 60 * 60)):
            return None
        return _RequestPrincipal(Identity(subject_id, None, role, True), version,
                                 token_row.row["session_hash"],
                                 tuple(json.loads(token_row.row["account_ids"])),
                                 token_row.client_id, token_row.row["scope"],
                                 token_row.row["expires_at"], token_row.family_id,
                                 token_row.row.get("flow_correlation_id"))

    def call(self, token_row, tool: str, arguments: dict):
        principal = self._live_principal(token_row)
        if (principal is None or "mcp:read" not in principal.scope.split()
                or tool not in _READ_ONLY_TOOL_NAMES or not isinstance(arguments, dict)):
            raise PermissionError("mcp_access_denied")
        context_token = _OAUTH_PRINCIPAL.set(principal)
        result = "denied"
        reason_code = None
        account_id = None
        try:
            account_id = self._selected_account(principal)
            if tool == "current_identity":
                result = "allowed"
                return {"role": principal.identity.role,
                        "account_selected": account_id is not None}
            if tool == "available_accounts":
                rows = ([{"selected": True}] if account_id is not None else [])
                result = "allowed"
                return rows
            if tool == "search_accounts":
                output = self._search_accounts(principal, arguments)
                result = "allowed"
                return output
            if not isinstance(account_id, str):
                raise PermissionError("mcp_account_context_required")
            requested_account = arguments.get("account_id")
            if requested_account is not None and requested_account != account_id:
                raise PermissionError("mcp_account_context_mismatch")
            identity = (Identity(principal.identity.subject_id, account_id,
                                 principal.identity.role, True)
                        if principal.identity.role == "client" else principal.identity)
            active = _OAUTH_PRINCIPAL.set(_RequestPrincipal(
                identity, principal.session_version, principal.session_hash,
                principal.account_ids,
                principal.client_id, principal.scope, principal.expires_at,
                principal.family_id, principal.flow_correlation_id))
            try:
                if tool == "available_services":
                    output = self._services(identity, account_id)
                elif tool == "effective_permissions":
                    output = self._permissions(identity, account_id)
                elif tool == "account_entitlements":
                    output = self._account_entitlements(identity, account_id)
                elif tool == "authorized_resources":
                    output = self._resources(identity, account_id, arguments)
                elif tool == "search_resources":
                    output = self._search_resources(identity, account_id, arguments)
                else:
                    output = self._resolve_resource_reference(
                        identity, account_id, arguments)
            finally:
                _OAUTH_PRINCIPAL.reset(active)
            result = "allowed"
            return output
        except PermissionError as exc:
            candidate = exc.args[0] if exc.args else None
            if candidate in {
                "mcp_account_not_consented", "mcp_account_unavailable",
                "mcp_account_directory_unavailable", "mcp_admin_permission_denied",
                "mcp_resource_scope_invalid", "mcp_admin_scope_required",
            }:
                reason_code = candidate
            raise
        finally:
            _OAUTH_PRINCIPAL.reset(context_token)
            self._audit(principal, tool, account_id, result, reason_code=reason_code)

    def _selected_account(self, principal):
        """Resolve one human-selected account; never expose or enumerate consented IDs."""
        if (principal is None or principal.client_id is None
                or principal.family_id is None
                or not self.oauth_store.family_is_active(
                    principal.family_id, principal.client_id)):
            return None
        selected = None
        if self.action_store is not None:
            try:
                selected = self.action_store.selected_oauth_account_context(
                    family_id=principal.family_id, client_id=principal.client_id,
                    actor_id=principal.identity.subject_id,
                    session_version=principal.session_version,
                    require_audit=principal.identity.role == "superadmin")
            except Exception:
                return None
        # A Superadmin must explicitly bind the account to this OAuth family
        # through the session+CSRF account-context flow, even for one consented
        # account. Client tokens with a single consented account retain their
        # existing implicit account context.
        if (selected is None and principal.identity.role == "client"
                and len(principal.account_ids) == 1):
            selected = principal.account_ids[0]
        if (not isinstance(selected, str) or selected not in principal.account_ids
                or self.store.account_is_active(selected) is not True):
            return None
        if principal.identity.role == "superadmin":
            return selected if self._resolve_admin_context(selected) is not None else None
        if principal.identity.role != "client":
            return None
        try:
            return selected if any(
                row.get("account_id", row.get("id")) == selected
                for row in self.store.client_contexts(principal.identity.subject_id)
            ) else None
        except Exception:
            return None

    def _services(self, identity, account_id):
        rows = self.store.resource_services_for_account(account_id)
        output = []
        for row in rows:
            service_id = row.get("id")
            if (row.get("status") != "active" or row.get("catalog_status") != "active"
                    or not isinstance(service_id, str)):
                continue
            if identity.role == "client":
                allowed = self.store.has_permission(identity.subject_id, account_id,
                                                     "servers:view", service_id)
            else:
                allowed = self._admin_allowed(identity, account_id, "admin:accounts:view", service_id)
            if allowed:
                output.append({key: row[key] for key in
                               ("id", "name", "service_type", "plugin_id") if key in row})
        return output

    def _permissions(self, identity, account_id):
        if identity.role == "client":
            caps = tuple(sorted(self.plugin_manager.permissions | {"servers:view"}))
            rows = self.store.permission_details_for_user(account_id, identity.subject_id, caps)
            return [{"permission": row["capability"], "effective": True}
                    for row in rows if row["effective"] is True]
        candidates = sorted(set(self.plugin_manager.permissions) | {"admin:accounts:view"})
        return [{"permission": cap, "effective": True} for cap in candidates
                if self._admin_allowed(identity, account_id, cap, account_id)]

    def _account_entitlements(self, identity, account_id):
        principal = _OAUTH_PRINCIPAL.get()
        if (identity.role != "superadmin" or principal is None
                or "mcp:admin" not in principal.scope.split()
                or not self._admin_allowed(identity, account_id,
                                           "admin:accounts:view", account_id)):
            raise PermissionError("mcp_admin_permission_denied")
        try:
            return self.store.account_package_entitlements(account_id)
        except Exception:
            raise PermissionError("mcp_account_entitlements_unavailable") from None

    def _resources(self, identity, account_id, arguments):
        resource_type = arguments.get("resource_type")
        permission = arguments.get("permission")
        if (not isinstance(resource_type, str) or resource_type not in self.resource_view._readable_types
                or not isinstance(permission, str) or permission not in self.resource_view._permissions):
            raise PermissionError("mcp_resource_scope_invalid")
        context = ClientContext(account_id, account_id, identity.role == "superadmin")
        resources = self.resource_view.discover(resource_type, permission=permission,
                                                context=context)
        return [{"id": item.id, "type": item.type,
                 "provider_id": item.provider_id, "service_id": item.service_id,
                 "status": item.status, "metadata": dict(item.metadata),
                 "revision": item.revision} for item in resources]

    @staticmethod
    def _bounded_page(arguments, *, maximum=50):
        page_size = arguments.get("page_size", 20)
        cursor = arguments.get("cursor")
        if type(page_size) is not int or not 1 <= page_size <= maximum:
            raise PermissionError("mcp_search_scope_invalid")
        if cursor is not None and (not isinstance(cursor, str) or not cursor
                                   or len(cursor) > 64):
            raise PermissionError("mcp_search_scope_invalid")
        return page_size, cursor

    def _search_accounts(self, principal, arguments):
        """Search only accounts already consented to and currently admin-visible."""
        if (principal.identity.role != "superadmin"
                or "mcp:admin" not in principal.scope.split()):
            raise PermissionError("mcp_admin_scope_required")
        query = arguments.get("query")
        if (not isinstance(query, str) or len(query) > 160
                or query != query.strip() or len(query) < 2):
            raise PermissionError("mcp_search_scope_invalid")
        page_size, cursor = self._bounded_page(arguments, maximum=20)
        offset = 0
        if cursor is not None:
            if not re.fullmatch(r"(?:0|[1-9][0-9]{0,2})", cursor):
                raise PermissionError("mcp_search_scope_invalid")
            offset = int(cursor)
        try:
            rows = self.oauth_account_resolver.list_consented_accounts(
                principal.identity, principal.session_version,
                principal.account_ids)
        except Exception:
            raise PermissionError("mcp_account_directory_unavailable") from None
        needle = query.casefold()
        matches = [row for row in rows
                   if needle in row["name"].casefold()]
        page = matches[offset:offset + page_size]
        next_cursor = (str(offset + page_size)
                       if offset + page_size < len(matches) else None)
        return {"items": [{"display_name": row["name"]} for row in page],
                "next_cursor": next_cursor,
                "ambiguity": "multiple" if len(matches) > 1 else
                    "single" if len(matches) == 1 else "none"}

    def _search_resources(self, identity, account_id, arguments):
        resource_type = arguments.get("resource_type")
        permission = arguments.get("permission")
        query = arguments.get("query", "")
        service_id = arguments.get("service_id")
        page_size, cursor = self._bounded_page(arguments)
        if (not isinstance(resource_type, str)
                or resource_type not in self.resource_view._readable_types
                or not isinstance(permission, str)
                or permission not in self.resource_view._permissions
                or service_id is not None and not isinstance(service_id, str)):
            raise PermissionError("mcp_resource_scope_invalid")
        context = ClientContext(account_id, account_id, identity.role == "superadmin")
        try:
            return self.resource_view.search(resource_type, permission=permission,
                query=query, context=context, page_size=page_size,
                cursor=cursor, service_id=service_id)
        except Exception:
            raise PermissionError("mcp_resource_scope_invalid") from None

    def _resolve_resource_reference(self, identity, account_id, arguments):
        resource_type = arguments.get("resource_type")
        permission = arguments.get("permission")
        reference = arguments.get("reference")
        service_id = arguments.get("service_id")
        if (not isinstance(resource_type, str)
                or resource_type not in self.resource_view._readable_types
                or not isinstance(permission, str)
                or permission not in self.resource_view._permissions
                or service_id is not None and not isinstance(service_id, str)):
            raise PermissionError("mcp_resource_scope_invalid")
        context = ClientContext(account_id, account_id, identity.role == "superadmin")
        try:
            return self.resource_view.resolve_reference(resource_type, reference,
                permission=permission, context=context, service_id=service_id)
        except Exception:
            raise PermissionError("mcp_resource_scope_invalid") from None

    def _admin_allowed(self, identity, account_id, permission, resource_id=None):
        from .contracts import AuthorizationRequest
        principal = _OAUTH_PRINCIPAL.get()
        if principal is None:
            return False
        context = ClientContext(account_id, account_id, True)
        decision = self.local_authorization.authorize_admin_subject(
            identity.subject_id, principal.session_version,
            AuthorizationRequest(identity, permission, client=context,
                                 resource_id=resource_id))
        return getattr(decision, "allowed", False) is True

    def _audit(self, principal, tool, account_id, result, *, reason_code=None):
        if self.audit is None:
            raise RuntimeError("mcp_audit_unavailable")
        try:
            emit_structured = getattr(self.audit, "emit_plugin_event", None)
            if callable(emit_structured):
                occurred = datetime.now(timezone.utc).isoformat(timespec="seconds")
                emit_structured(occurred_at=occurred, event="mcp.tool." + tool,
                    actor_ref=hashlib.sha256(principal.identity.subject_id.encode()).hexdigest(),
                    result=result, stream="audit", source_plugin="mission-control-mcp",
                    category="authorization", severity="info",
                    account_ref=(hashlib.sha256(account_id.encode()).hexdigest()
                                 if account_id else None),
                    correlation_id=(principal.flow_correlation_id
                                    or secrets.token_hex(16)), reason_code=reason_code,
                    metadata_json=json.dumps({"client_ref": hashlib.sha256(
                        principal.client_id.encode()).hexdigest(), "tool": tool},
                        separators=(",", ":")))
            else:
                fields = {
                    "actor_hash": hashlib.sha256(
                        principal.identity.subject_id.encode("utf-8", "strict")
                    ).hexdigest(), "result": result}
                if reason_code is not None:
                    fields["reason_code"] = reason_code
                self.audit.emit("mcp.tool." + tool, fields)
        except Exception as exc:
            raise RuntimeError("mcp_audit_unavailable") from exc


def register_external_oauth(app, *, root, issuer, rate_key, introspection_secret,
                            identity_service, sessions, store, auth_store,
                            local_authorization, plugin_manager, resource_registry,
                            account_directory, oauth_account_resolver,
                            account_context, audit,
                            resource_uri=None, csrf=None,
                            action_confirmation_authorizer=None,
                            action_store_key=None, resource_authorization=None,
                            authorization_coordinator=None,
                            core_customer_create_policy=None):
    """Install Core AS and the authenticated MCP adapter if explicitly configured."""
    if not issuer:
        return None
    parsed_issuer = urlsplit(issuer)
    if (parsed_issuer.scheme != "https" or not parsed_issuer.netloc
            or parsed_issuer.path not in ("", "/") or parsed_issuer.query
            or parsed_issuer.fragment or parsed_issuer.username or parsed_issuer.password):
        raise ValueError("external_oauth_issuer_must_be_https_origin")
    if not isinstance(introspection_secret, str) or len(introspection_secret) < 32:
        raise ValueError("external_oauth_introspection_secret_required")
    resource_uri = resource_uri or issuer.rstrip("/") + "/mcp"
    parsed_resource = urlsplit(resource_uri)
    if (parsed_resource.scheme != "https" or not parsed_resource.netloc
            or parsed_resource.username or parsed_resource.password
            or parsed_resource.query or parsed_resource.fragment):
        raise ValueError("external_oauth_resource_uri_must_be_https")
    try:
        from authlib.integrations.flask_oauth2 import AuthorizationServer
        from authlib.oauth2.rfc6749 import grants
        from authlib.oauth2.rfc6749.errors import InvalidRequestError
        from authlib.oauth2.rfc7636 import CodeChallenge
    except ImportError as exc:
        raise RuntimeError("external_oauth_authlib_unavailable") from exc

    oauth_store = OAuthStore(Path(root) / "external-oauth.sqlite3", rate_key=rate_key,
                             authorization_coordinator=authorization_coordinator)
    oauth_store.initialize_schema()
    if resource_authorization is not None:
        oauth_store.assistant_action_family_revoker = (
            resource_authorization.revoke_assistant_action_family_internal)
    adapter = MCPReadAdapter(oauth_store=oauth_store, store=store, auth_store=auth_store,
        local_authorization=local_authorization, plugin_manager=plugin_manager,
        resource_registry=resource_registry, account_directory=account_directory,
oauth_account_resolver=oauth_account_resolver,
        account_context=account_context, audit=audit,
        resource_authorization=resource_authorization,
        authorization_coordinator=authorization_coordinator)
    if action_store_key is not None:
        adapter.configure_action_runtime(root, action_store_key,
            authorization_coordinator=authorization_coordinator,
            core_customer_create_policy=core_customer_create_policy)
    app.config.update(OAUTH2_ACCESS_TOKEN_GENERATOR=True,
        OAUTH2_REFRESH_TOKEN_GENERATOR=True,
        OAUTH2_TOKEN_EXPIRES_IN={"authorization_code": 600, "refresh_token": 600},
        OAUTH2_SCOPES_SUPPORTED=sorted(_SCOPES))

    def save_token(token, req):
        old_refresh = getattr(req, "refresh_token", None)
        try:
            oauth_store.save_token(token, req.client, req.user, old_refresh=old_refresh,
                authorization_code_hash=getattr(req, "authorization_code_hash", None))
        except _RefreshReplay:
            audit_oauth("oauth.refresh_reuse", "denied",
                        client_id=getattr(old_refresh, "client_id", None), category="token")
            from authlib.oauth2.rfc6749.errors import InvalidGrantError
            raise InvalidGrantError() from None
        except _AuthorizationCodeReplay:
            audit_oauth("oauth.authorization_code_reuse", "denied",
                        client_id=getattr(req.client, "client_id", None), category="token")
            from authlib.oauth2.rfc6749.errors import InvalidGrantError
            raise InvalidGrantError() from None

    server = AuthorizationServer(app, query_client=oauth_store.client,
        save_token=save_token)

    store_instance = oauth_store
    adapter_instance = adapter

    class AuthorizationCodeGrant(CodeGrantMixin, grants.AuthorizationCodeGrant):
        oauth_store = store_instance
        def validate_token_request(self):
            # Authlib runs extension hooks from a set, so do the claim only
            # after its full validator (including PKCE/resource hooks) returns.
            super().validate_token_request()
            authorization_code = self.request.authorization_code
            code_hash = self.oauth_store.claim_authorization_code(
                authorization_code._raw_code, self.request.client.client_id)
            if code_hash is None:
                from authlib.oauth2.rfc6749.errors import InvalidGrantError
                raise InvalidGrantError(description="Authorization code was already used.")
            self.request.authorization_code_hash = code_hash

    class RefreshGrant(grants.RefreshTokenGrant):
        oauth_store = store_instance
        INCLUDE_NEW_REFRESH_TOKEN = True
        TOKEN_ENDPOINT_AUTH_METHODS = ["none"]
        def authenticate_refresh_token(self, raw):
            item = self.oauth_store.refresh_token(raw)
            return item if item and not item.revoked and not item.is_expired() else None
        def authenticate_user(self, credential):
            return adapter_instance._live_principal(credential)
        def revoke_old_credential(self, credential):
            # The prior refresh token is invalidated only after the replacement
            # has been durably stored. A failed rotation leaves no usable result.
            db = self.oauth_store._connect()
            try:
                db.execute("UPDATE oauth_tokens SET revoked=1 WHERE token_hash=?",
                           (credential.token_hash,))
            finally:
                db.close()

    class S256CodeChallenge(CodeChallenge):
        SUPPORTED_CODE_CHALLENGE_METHOD = ["S256"]

    class MCPResourceIndicator:
        def __init__(self, expected): self.expected = expected
        def __call__(self, grant):
            grant.register_hook("after_validate_authorization_request_payload",
                                self.validate_resource)
            grant.register_hook("after_validate_token_request", self.validate_resource)
        def validate_resource(self, grant, *args):
            requested = grant.request.payload.data.get("resource")
            if requested is not None and requested != self.expected:
                raise InvalidRequestError("Invalid resource indicator.")

    server.register_grant(AuthorizationCodeGrant, [
        S256CodeChallenge(required=True), MCPResourceIndicator(resource_uri)])
    server.register_grant(RefreshGrant)
    bp = Blueprint("core_external_oauth", __name__)

    @bp.before_request
    def oauth_request_correlation():
        g.external_oauth_correlation_id = secrets.token_hex(16)
        g.external_oauth_correlation_source = "request"

    @bp.after_request
    def attach_oauth_correlation(response):
        if (request.path == "/oauth/authorize"
                and not getattr(g, "external_oauth_response_audited", False)):
            log_authorization_response(
                response, expected_state=request.values.get("state"))
        correlation_id = getattr(g, "external_oauth_correlation_id", None)
        if isinstance(correlation_id, str):
            response.headers["X-47Flare-Correlation-ID"] = correlation_id
        return response

    def bind_flow_correlation(state, source="state"):
        flow_id = _oauth_flow_correlation_id(state)
        if flow_id:
            g.external_oauth_correlation_id = flow_id
            g.external_oauth_correlation_source = source
        return flow_id

    def audit_oauth(event, result, *, client_id=None, account_id=None, category="oauth",
                    reason_code=None, correlation_id=None, metadata=None):
        allowed_reasons = {
            "rate_limited", "csrf_missing", "csrf_mismatch",
            "account_selection_empty", "account_selection_unavailable",
            "authorization_request_invalid", "oauth_client_not_registered",
            "oauth_client_revoked", "oauth_client_expired",
            "oauth_client_id_invalid", "oauth_client_authentication_failed",
        }
        if reason_code not in allowed_reasons:
            reason_code = "rate_limited" if result == "throttled" else None
        if correlation_id is None and has_request_context():
            correlation_id = getattr(g, "external_oauth_correlation_id", None)
        if not isinstance(correlation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", correlation_id):
            correlation_id = secrets.token_hex(16)
        safe_metadata = {}
        allowed_metadata = {
            "oauth_stage", "redirect_target", "redirect_path", "query_keys",
            "correlation_source", "state_present", "state_matches",
            "issuer_present", "issuer_matches", "code_present", "error_present",
        }
        for key, value in (metadata.items() if isinstance(metadata, dict) else ()):
            if key not in allowed_metadata:
                continue
            if key in {"state_present", "state_matches", "issuer_present",
                       "issuer_matches", "code_present", "error_present"}:
                if type(value) is bool:
                    safe_metadata[key] = "true" if value else "false"
            elif isinstance(value, str) and len(value) <= 128 and re.fullmatch(
                    r"[a-z0-9_,/-]{1,128}", value):
                safe_metadata[key] = value
        if isinstance(metadata, dict) and type(metadata.get("status_code")) is int:
            if 100 <= metadata["status_code"] <= 599:
                safe_metadata["status_code"] = metadata["status_code"]
        if isinstance(metadata, dict) and type(metadata.get("account_count")) is int:
            if 0 <= metadata["account_count"] <= 100:
                safe_metadata["count"] = metadata["account_count"]
        emit_structured = getattr(auth_store, "emit_plugin_event", None)
        if callable(emit_structured):
            emit_structured(occurred_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                event=event, actor_ref="anonymous", result=result, stream="audit",
                source_plugin="mission-control-mcp", category=category,
                severity="warning" if result == "denied" else "info",
                account_ref=hashlib.sha256(account_id.encode()).hexdigest()
                    if isinstance(account_id, str) else None,
                correlation_id=correlation_id,
                reason_code=reason_code,
                metadata_json=json.dumps({**({"client_ref": hashlib.sha256(
                    client_id.encode()).hexdigest()} if isinstance(client_id, str) else {}),
                    **safe_metadata}, separators=(",", ":")))
        else:
            fields = {"actor_hash": "anonymous", "result": result,
                      "correlation_id": correlation_id}
            if safe_metadata:
                fields["metadata"] = safe_metadata
            if reason_code is not None:
                fields["reason_code"] = reason_code
            if isinstance(client_id, str):
                fields["client_ref"] = hashlib.sha256(client_id.encode()).hexdigest()
            audit.emit(event, fields)

    def report_client_lookup_failure(client_id, reason_code):
        correlation_id = getattr(g, "external_oauth_correlation_id", None) \
            if has_request_context() else None
        if not isinstance(correlation_id, str):
            correlation_id = secrets.token_hex(16)
        client_ref = (hashlib.sha256(client_id.encode("utf-8", "strict")).hexdigest()
                      if isinstance(client_id, str) and client_id else "unavailable")
        logger = current_app.logger if has_request_context() else logging.getLogger(
            "47flare.external_oauth")
        logger.warning(
            "mcp_oauth_client_lookup_denied correlation_id=%s reason_code=%s client_ref=%s",
            correlation_id, reason_code, client_ref)
        if has_request_context():
            g.external_oauth_client_lookup_reason = reason_code
        audit_oauth("auth.oauth_client_lookup", "denied", client_id=client_id,
                    category="authentication", reason_code=reason_code,
                    correlation_id=correlation_id)

    oauth_store.client_lookup_diagnostic = report_client_lookup_failure

    def rate(action, limit):
        source = (request.remote_addr or "unknown")[:128]
        minute_ok = oauth_store.allow(action + ":minute", source, limit=limit)
        hour_ok = oauth_store.allow(action + ":hour", source,
                                    limit=limit * 4, window=3600)
        if not minute_ok or not hour_ok:
            audit_oauth("oauth.rate_limited", "throttled", category=action)
            return False
        client_id = request.values.get("client_id")
        if not client_id and action == "mcp_tool":
            authorization = request.headers.get("Authorization", "")
            raw_token = authorization[7:] if authorization.startswith("Bearer ") else ""
            item = oauth_store.token(raw_token, "access") if 0 < len(raw_token) <= 8192 else None
            client_id = item.client_id if item is not None else None
        if isinstance(client_id, str) and len(client_id) <= 256:
            scoped = source + ":" + client_id
            for suffix, bucket_limit, window in ((":minute", limit, 60),
                                                  (":hour", limit * 4, 3600)):
                if not oauth_store.allow(action + suffix, scoped,
                                         limit=bucket_limit, window=window):
                    audit_oauth("oauth.rate_limited", "throttled", client_id=client_id,
                                category=action)
                    return False
        return True

    def with_authorization_issuer(response, state=None):
        """Add RFC 9207 issuer identification to registered-client redirects."""
        location = response.headers.get("Location")
        if not isinstance(location, str) or not location:
            return response
        parsed = urlsplit(location)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return response
        query = [(key, value) for key, value in parse_qsl(
            parsed.query, keep_blank_values=True) if key != "iss"]
        if isinstance(state, str) and state:
            query = [(key, value) for key, value in query if key != "state"]
            query.append(("state", state))
        query.append(("iss", issuer.rstrip("/")))
        response.headers["Location"] = urlunsplit((
            parsed.scheme, parsed.netloc, parsed.path, urlencode(query), parsed.fragment))
        return response

    def log_authorization_response(response, *, expected_state=None):
        g.external_oauth_response_audited = True
        fields = _safe_authorization_response_fields(
            response, expected_state=expected_state,
            expected_issuer=issuer.rstrip("/"))
        correlation_id = getattr(g, "external_oauth_correlation_id", "unavailable")
        safe_fields = " ".join(f"{key}={value}" for key, value in fields.items())
        current_app.logger.info(
            "mcp_oauth_authorization_response correlation_id=%s %s",
            correlation_id, safe_fields)

        target = ("loopback_callback" if fields["callback_scheme"] == "http"
                  and fields["callback_host"] in {"localhost", "127.0.0.1", "::1"}
                  else "external_https" if fields["callback_scheme"] == "https"
                  else fields["callback_scheme"] if fields["callback_scheme"] in {
                      "invalid", "none", "other"} else "other")
        path = (fields["callback_path"].lstrip("/")
                if fields["callback_path"] in {"/callback", "/oauth/callback"}
                else fields["callback_path"])
        response.headers["X-47Flare-OAuth-Response-Stage"] = "http_response_built"
        response.headers["X-47Flare-OAuth-Redirect-Target"] = target
        response.headers["X-47Flare-OAuth-Redirect-Path"] = path
        response.headers["X-47Flare-OAuth-Query-Keys"] = fields["query_keys"]
        audit_oauth("auth.oauth_http_response_built",
            "built" if 200 <= fields["response_status"] < 400 else "failed",
            category="authentication", correlation_id=correlation_id,
            metadata={"oauth_stage": "http_response_built",
                      "status_code": fields["response_status"],
                      "redirect_target": target, "redirect_path": path,
                      "query_keys": fields["query_keys"],
                      "state_present": fields["state_present"],
                      "state_matches": fields["state_matches"],
                      "issuer_present": fields["issuer_present"],
                      "issuer_matches": fields["issuer_matches"],
                      "code_present": fields["code_present"],
                      "error_present": fields["error_present"],
                      "correlation_source": getattr(
                          g, "external_oauth_correlation_source", "request")})

    oauth_store.authorization_code_issued_diagnostic = lambda flow_id: audit_oauth(
        "auth.oauth_authorization_code_issued", "issued",
        category="authentication", correlation_id=flow_id,
        metadata={"oauth_stage": "authorization_code_issued",
                  "correlation_source": "state"})

    oauth_store.refresh_reuse_audit = lambda client_id: audit_oauth(
        "oauth.refresh_reuse", "denied", client_id=client_id, category="token")
    oauth_store.authorization_code_reuse_audit = lambda client_id: audit_oauth(
        "oauth.authorization_code_reuse", "denied", client_id=client_id,
        category="token")

    def live_session_version(identity):
        if identity.role == "superadmin":
            row = auth_store.get_active_admin(identity.subject_id)
            return row["session_version"] if row else None
        if identity.role == "client":
            version = session.get("standalone_client_version")
            if (type(version) is int
                    and store.client_identity(identity.subject_id, version) is not None):
                return version
            return None
        return None

    def authorize_client_action_confirmation(identity, action, pending):
        """Authorize only the initiating client to confirm its own live action."""
        if (identity is None or identity.authenticated is not True
                or identity.role != "client" or not isinstance(pending, dict)
                or adapter.action_runtime is None or adapter.action_store is None):
            return False
        version = live_session_version(identity)
        if type(version) is not int or pending.get("session_version") != version:
            return False
        family_id, client_id = pending.get("family_id"), pending.get("client_id")
        family = next((row for row in oauth_store.active_families_for_subject(
            identity.subject_id, "client", version)
            if row.get("family_id") == family_id and row.get("client_id") == client_id), None)
        if (family is None or not oauth_store.family_is_active(family_id, client_id)
                or "mcp:read" not in family["scope"].split()
                or action.oauth_scope not in family["scope"].split()
                or not store.validate_client_session_hash(
                    identity.subject_id, version, family["session_hash"],
                    max_age_seconds=4 * 60 * 60)
                or not hmac.compare_digest(
                    browser_session_hash(identity) or "", family["session_hash"])):
            return False
        account_id = adapter.action_store.selected_oauth_account_context(
            family_id=family_id, client_id=client_id,
            actor_id=identity.subject_id, session_version=version,
            require_audit=False)
        if account_id is None and len(family["account_ids"]) == 1:
            account_id = family["account_ids"][0]
        if (account_id not in family["account_ids"]
                or pending.get("account_id") != account_id
                or store.account_is_active(account_id) is not True):
            return False
        if action.id != pending.get("action_id") or action.version != pending.get("action_version"):
            return False
        principal = _RequestPrincipal(
            Identity(identity.subject_id, None, "client", True), version,
            family["session_hash"], family["account_ids"], client_id,
            family["scope"], family["expires_at"], family_id)
        context_token = _OAUTH_PRINCIPAL.set(principal)
        try:
            broker = adapter.action_runtime.broker
            action_principal = broker._principal()
            client = broker._context_for_action(action, action_principal)
            if client is None or client.access_account_id != account_id:
                return False
            parameters = pending.get("parameters")
            resource_id = pending.get("resource_id")
            idempotency_key = pending.get("idempotency_key")
            if not isinstance(parameters, dict) or not isinstance(idempotency_key, str):
                return False
            broker._authorize_parameter_references(action, parameters, client)
            broker._authorize(action, action_principal, resource_id, client)
            binding = broker._binding(action, action_principal, parameters, resource_id,
                                      idempotency_key, client)
            return bool(
                binding.actor_id == identity.subject_id
                and binding.account_id == pending.get("account_id")
                and binding.action_id == pending.get("action_id")
                and binding.action_version == pending.get("action_version")
                and binding.client_id == client_id
                and binding.session_version == version
                and binding.oauth_family_id == family_id
                and binding.resource_id == pending.get("resource_id")
                and binding.resource_revision == pending.get("resource_revision"))
        except Exception:
            return False
        finally:
            _OAUTH_PRINCIPAL.reset(context_token)

    def _pending_authorized_targets(pending):
        from .resource_authorization import (
            AssistantActionTargetBinding, AuthorizedActionTargets)
        rows = pending.get("authorized_targets") if isinstance(pending, dict) else None
        if not isinstance(rows, list) or len(rows) != 2:
            return None
        try:
            targets = AuthorizedActionTargets(tuple(
                AssistantActionTargetBinding(**row) for row in rows))
        except Exception:
            return None
        if targets.binding_digest != pending.get("target_binding_hash"):
            return None
        return targets

    def _confirmed_source_projection(action, targets):
        """Resolve only a safe Registry label for the already-authorized source."""
        if targets is None or adapter.resource_authorization is None:
            return None
        try:
            source = targets.for_slot("source")
            target_policy = adapter.resource_authorization.assistant_action_target_binding(
                action)
            if (source.kind != "resource" or target_policy is None
                    or source.resource_type != target_policy.target_resource_type):
                return None
            label_keys = {
                "domain": ("fqdn", "domain", "name", "display_name", "label"),
                "database": ("database_name", "name", "display_name", "label"),
                "site": ("domain", "fqdn", "name", "display_name", "label"),
                "hosting": ("domain", "fqdn", "name", "display_name", "label"),
            }.get(source.resource_type, ())
            metadata = adapter.resource_registry.resolve_active_resource_metadata(
                account_id=source.account_id,
                plugin_id=target_policy.target_provider_id,
                service_id=source.service_id,
                resource_type=source.resource_type,
                resource_id=source.resource_id,
                active_plugin=lambda plugin_id: (
                    plugin_manager.states.get(plugin_id) == "enabled"),
                allowed_metadata_keys=label_keys)
            label = None
            if isinstance(metadata, dict):
                for key in label_keys:
                    value = metadata.get(key)
                    if (isinstance(value, str) and value.strip()
                            and len(value.strip()) <= 160
                            and not any(ord(char) < 32 for char in value)
                            and "://" not in value and "/" not in value
                            and "\\" not in value
                            and re.search(
                                r"(?i)(password|passwd|secret|token|credential|private.?key)",
                                value) is None):
                        label = value.strip()
                        break
            return {
                "type": source.resource_type,
                "label": label,
                "reference": source.resource_id,
                "label_status": "registry_metadata" if label else "id_only",
            }
        except Exception:
            return None

    def bind_assistant_action_destination(identity, version, action, pending,
                                          destination_name):
        """Resolve a human-entered exact destination and encrypt its target binding."""
        provider = adapter.resource_authorization
        if (provider is None or adapter.action_store is None
                or not provider.assistant_action_uses_targets(action)
                or identity is None or identity.role != "superadmin"
                or not isinstance(version, int)
                or not isinstance(destination_name, str) or not destination_name
                or len(destination_name) > 160
                or destination_name != destination_name.strip()
                or request.content_length is not None and request.content_length > 4096):
            return False
        if not oauth_store.allow("assistant_action_target_selection", identity.subject_id,
                                 limit=12, window=60):
            return False
        try:
            from .contracts import AuthorizationRequest
            view_accounts = local_authorization.authorize_admin_subject(
                identity.subject_id, version, AuthorizationRequest(
                    identity=Identity(identity.subject_id, None, "superadmin", True),
                    permission="admin:accounts:view", client=None,
                    resource_id=None, resource_type="account"))
            if getattr(view_accounts, "allowed", False) is not True:
                return False
        except Exception:
            return False
        try:
            matches = store.active_account_matches_exact(destination_name)
        except Exception:
            return False
        if len(matches) != 1:
            return False
        destination_id = matches[0].get("id")
        destination = store.active_account_target_summary(destination_id)
        if (not isinstance(destination, dict) or destination.get("name") != destination_name
                or store.account_is_active(destination_id) is not True):
            return False
        family_id, client_id = pending.get("family_id"), pending.get("client_id")
        try:
            family = next((row for row in oauth_store.active_families_for_subject(
                identity.subject_id, "superadmin", version)
                if row.get("family_id") == family_id
                and row.get("client_id") == client_id), None)
        except Exception:
            return False
        if (family is None or family.get("subject_id") != identity.subject_id
                or family.get("session_version") != version
                or not oauth_store.family_is_active(family_id, client_id)
                or destination_id not in family.get("account_ids", ())
                or pending.get("account_id") not in family.get("account_ids", ())
                or pending.get("session_version") != version
                or pending.get("actor_id") != identity.subject_id
                or pending.get("action_id") != action.id
                or pending.get("action_version") != action.version):
            return False
        source_account_id = adapter.action_store.selected_oauth_account_context(
            family_id=family_id, client_id=client_id, actor_id=identity.subject_id,
            session_version=version, require_audit=True)
        if (source_account_id != pending.get("account_id")
                or store.account_is_active(source_account_id) is not True):
            return False
        principal = _RequestPrincipal(
            Identity(identity.subject_id, None, "superadmin", True), version,
            family["session_hash"], family["account_ids"], client_id,
            family["scope"], family["expires_at"], family_id)
        context_token = _OAUTH_PRINCIPAL.set(principal)
        try:
            broker = adapter.action_runtime.broker
            action_principal = broker._principal()
            source_context = broker._context_for_action(action, action_principal)
            if (source_context is None
                    or source_context.access_account_id != source_account_id):
                return False
            resource = adapter._action_resource_view(action).get(
                pending.get("resource_id"), permission=action.capability,
                context=source_context)
            target_policy = provider.assistant_action_target_binding(action)
            if target_policy is None:
                return False
            if (resource is None or resource.type != action.resource_type
                    or resource.account_id != source_account_id
                    or resource.type != target_policy.target_resource_type
                    or resource.provider_id != target_policy.target_provider_id
                    or not isinstance(resource.revision, int)):
                return False
            destination_service_id = store.resource_service_id_for_key(
                destination_id, target_policy.target_service_key,
                target_policy.target_provider_id)
            if (not isinstance(destination_service_id, str)
                    or not store.resource_service_is_active(
                        destination_id, destination_service_id,
                        target_policy.target_provider_id)):
                return False
            from .resource_authorization import (
                AssistantActionTargetBinding, AuthorizedActionTargets)
            targets = AuthorizedActionTargets((
                AssistantActionTargetBinding(
                    "source", "resource", resource.type, resource.id,
                    source_account_id, resource.service_id, str(resource.revision)),
                AssistantActionTargetBinding(
                    "destination", "account", "account", destination_id,
                    destination_id, destination_service_id, destination["revision"]),
            ))
            if provider.preflight_assistant_action_targets(
                    principal=action_principal, action=action,
                    client_context=source_context, targets=targets) is not True:
                return False
            parameters = pending.get("parameters")
            idempotency_key = pending.get("idempotency_key")
            if not isinstance(parameters, dict) or not isinstance(idempotency_key, str):
                return False
            request_digest = hashlib.sha256(json.dumps(
                parameters, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False).encode()).hexdigest()
            reference = broker.audit_reference
            audit_fields = {
                "actor_ref": reference(identity.subject_id),
                "operation_ref": reference(pending["operation_id"]),
                "source_ref": reference(resource.id),
                "destination_ref": reference(destination_id),
                "correlation_id": pending.get("correlation_id"),
            }
            audit.emit("assistant_action_target_selection_attempt", audit_fields)
            target_rows = [{
                "slot": item.slot, "kind": item.kind,
                "resource_type": item.resource_type, "resource_id": item.resource_id,
                "account_id": item.account_id, "service_id": item.service_id,
                "revision": item.revision,
            } for item in targets.bindings]
            if not adapter.action_store.bind_pending_action_targets(
                    pending["operation_id"], actor_id=identity.subject_id,
                    session_version=version, targets=target_rows,
                    target_binding_hash=targets.binding_digest,
                    destination_label=destination_name):
                return False
            return flush_assistant_action_target_audit_outbox()
        except Exception:
            return False
        finally:
            _OAUTH_PRINCIPAL.reset(context_token)

    def authorize_superadmin_action_confirmation(identity, action, pending):
        provider = adapter.resource_authorization
        if (identity is None or identity.authenticated is not True
                or identity.role != "superadmin" or not isinstance(pending, dict)
                or adapter.action_runtime is None or adapter.action_store is None):
            return False
        version = live_session_version(identity)
        if type(version) is not int or pending.get("session_version") != version:
            return False
        family_id, client_id = pending.get("family_id"), pending.get("client_id")
        try:
            family = next((row for row in oauth_store.active_families_for_subject(
                identity.subject_id, "superadmin", version)
                if row.get("family_id") == family_id
                and row.get("client_id") == client_id), None)
        except Exception:
            return False
        if (family is None or not oauth_store.family_is_active(family_id, client_id)
                or family.get("subject_id") != identity.subject_id
                or family.get("role") != "superadmin"
                or family.get("session_version") != version
                or not hmac.compare_digest(browser_session_hash(identity) or "",
                                           family.get("session_hash", ""))
                or not isinstance(family.get("scope"), str)
                or "mcp:read" not in family["scope"].split()
                or action.oauth_scope not in family["scope"].split()
                or action.operation == "admin" and "mcp:admin" not in family["scope"].split()
                or action.id != pending.get("action_id")
                or action.version != pending.get("action_version")):
            return False
        broker = adapter.action_runtime.broker
        if action.id in broker.core_action_ids:
            if pending.get("account_id") is not None:
                return False
            principal = _RequestPrincipal(
                Identity(identity.subject_id, None, "superadmin", True), version,
                family["session_hash"], family["account_ids"], client_id,
                family["scope"], family["expires_at"], family_id)
            context_token = _OAUTH_PRINCIPAL.set(principal)
            try:
                action_principal = broker._principal()
                client = broker._context_for_action(action, action_principal)
                if client is not None:
                    return False
                if (broker.availability_check is None
                        or broker.availability_check(action, client) is not True):
                    return False
                parameters = pending.get("parameters")
                idempotency_key = pending.get("idempotency_key")
                if not isinstance(parameters, dict) or not isinstance(idempotency_key, str):
                    return False
                broker._authorize(action, action_principal, None, None)
                binding = broker._binding(action, action_principal, parameters,
                                          None, idempotency_key, None)
                return bool(
                    binding.actor_id == identity.subject_id
                    and binding.account_id is None
                    and binding.action_id == pending.get("action_id")
                    and binding.action_version == pending.get("action_version")
                    and binding.client_id == client_id
                    and binding.session_version == version
                    and binding.oauth_family_id == family_id
                    and binding.resource_id is None
                    and binding.confirmation_class == pending.get("confirmation_class")
                    and binding.confirmation_policy_revision == pending.get(
                        "confirmation_policy_revision"))
            except Exception:
                return False
            finally:
                _OAUTH_PRINCIPAL.reset(context_token)
        if provider is None:
            return False
        account_id = adapter.action_store.selected_oauth_account_context(
            family_id=family_id, client_id=client_id,
            actor_id=identity.subject_id, session_version=version,
            require_audit=True)
        if (account_id not in family["account_ids"]
                or pending.get("account_id") != account_id
                or store.account_is_active(account_id) is not True):
            return False
        principal = _RequestPrincipal(
            Identity(identity.subject_id, None, "superadmin", True), version,
            family["session_hash"], family["account_ids"], client_id,
            family["scope"], family["expires_at"], family_id)
        context_token = _OAUTH_PRINCIPAL.set(principal)
        try:
            action_principal = broker._principal()
            client = broker._context_for_action(action, action_principal)
            if client is None or client.access_account_id != account_id:
                return False
            parameters = pending.get("parameters")
            resource_id = pending.get("resource_id")
            idempotency_key = pending.get("idempotency_key")
            if not isinstance(parameters, dict) or not isinstance(idempotency_key, str):
                return False
            if (not broker._is_live(action)
                    or broker.availability_check is None
                    or broker.availability_check(action, client) is not True):
                return False
            broker._authorize_parameter_references(action, parameters, client)
            from .contracts import AuthorizationRequest
            decision = broker.authorization.authorize(AuthorizationRequest(
                identity=action_principal.identity, permission=action.capability,
                client=client, resource_id=resource_id,
                resource_type=action.resource_type))
            if getattr(decision, "allowed", False) is not True:
                return False
            if provider.preflight_assistant_action_grant(
                    identity=action_principal.identity, client_context=client,
                    action=action, account_id=account_id, resource_id=resource_id,
                    client_id=client_id, family_id=family_id,
                    account_ids=family["account_ids"],
                    oauth_scopes=action_principal.oauth_scopes,
                    session_version=version) is not True:
                return False
            binding = broker._binding(action, action_principal, parameters,
                                      resource_id, idempotency_key, client)
            if not (binding.actor_id == identity.subject_id
                    and binding.account_id == account_id
                    and binding.action_id == action.id
                    and binding.action_version == action.version
                    and binding.client_id == client_id
                    and binding.session_version == version
                    and binding.oauth_family_id == family_id
                    and binding.resource_id == pending.get("resource_id")
                    and binding.resource_revision == pending.get("resource_revision")
                    and binding.confirmation_class == pending.get("confirmation_class")
                    and binding.confirmation_policy_revision == pending.get(
                        "confirmation_policy_revision")):
                return False
            if provider.assistant_action_uses_targets(action):
                targets = _pending_authorized_targets(pending)
                if targets is None:
                    # The first human POST only binds the destination. It
                    # does not approve or issue execution authority.
                    if request.method == "POST":
                        return False
                    return provider.preflight_assistant_action_grant(
                        identity=action_principal.identity, client_context=client,
                        action=action, account_id=account_id, resource_id=resource_id,
                        client_id=client_id, family_id=family_id,
                        account_ids=family["account_ids"],
                        oauth_scopes=action_principal.oauth_scopes,
                        session_version=version) is True
                if provider.preflight_assistant_action_targets(
                        principal=action_principal, action=action,
                        client_context=client, targets=targets) is not True:
                    return False
                if request.method == "POST":
                    provider.issue_assistant_action_target_grant(
                        action=action, targets=targets, client_id=client_id,
                        family_id=family_id, account_ids=family["account_ids"],
                        oauth_scopes=action_principal.oauth_scopes,
                        session_version=version, request_digest=hashlib.sha256(
                            json.dumps(parameters, ensure_ascii=False, sort_keys=True,
                                separators=(",", ":"), allow_nan=False).encode()
                        ).hexdigest(), idempotency_key=idempotency_key, ttl_seconds=300)
                return True
            if request.method == "POST":
                provider.issue_assistant_action_grant(
                    action=action, account_id=account_id, resource_id=resource_id,
                    client_id=client_id, family_id=family_id,
                    account_ids=family["account_ids"],
                    oauth_scopes=action_principal.oauth_scopes,
                    session_version=version, ttl_seconds=300)
            return True
        except Exception:
            return False
        finally:
            _OAUTH_PRINCIPAL.reset(context_token)

    def authorize_action_confirmation(identity, action, pending):
        if identity is None:
            return False
        if identity.role == "client":
            return authorize_client_action_confirmation(identity, action, pending)
        if identity.role == "superadmin":
            return authorize_superadmin_action_confirmation(identity, action, pending)
        return False

    def allowed_accounts(identity):
        if identity.role == "client":
            return [{"account_id": row["account_id"], "name": row["name"]}
                    for row in store.client_contexts(identity.subject_id)]
        if identity.role == "superadmin":
            try:
                rows = account_directory.for_plugin("core").list_active()
            except Exception:
                return []
            version = live_session_version(identity)
            if version is None:
                return []
            eligible = []
            for row in rows:
                account_id = row.get("account_id", row.get("id"))
                if not isinstance(account_id, str) or store.account_is_active(account_id) is not True:
                    continue
                from .contracts import AuthorizationRequest
                context = ClientContext(account_id, account_id, True)
                request_ = AuthorizationRequest(identity, "admin:accounts:view",
                    client=context, resource_id=account_id, resource_type="account")
                decision = local_authorization.authorize_admin_subject(
                    identity.subject_id, version, request_)
                if getattr(decision, "allowed", False) is True:
                    eligible.append({"id": account_id, "account_id": account_id,
                                     "name": row["name"]})
            return eligible
        return []

    def browser_session_hash(identity):
        if identity.role == "client":
            session_id = session.get("standalone_client_session_id")
            if not isinstance(session_id, str):
                return None
            digest = _digest(session_id)
            if not store.validate_client_session_hash(
                    identity.subject_id, live_session_version(identity), digest,
                    max_age_seconds=4 * 60 * 60):
                return None
            return digest
        # Superadmin sign-out and password changes advance this session epoch.
        return _digest(identity.subject_id + ":" + str(live_session_version(identity)))

    if action_confirmation_authorizer is None:
        # Core-owned default supports client self-confirmation and exact
        # OAuth-family-bound Superadmin grants through Resource Authorization.
        action_confirmation_authorizer = authorize_action_confirmation

    @bp.get("/.well-known/oauth-authorization-server")
    def authorization_metadata():
        base = issuer.rstrip("/")
        return jsonify({"issuer": base, "authorization_endpoint": base + "/oauth/authorize",
            "token_endpoint": base + "/oauth/token", "registration_endpoint": base + "/oauth/register",
            "revocation_endpoint": base + "/oauth/revoke", "introspection_endpoint": base + "/oauth/introspect",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": True,
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": sorted(_SCOPES), "client_id_metadata_document_supported": False})

    @bp.get("/.well-known/oauth-protected-resource")
    @bp.get("/.well-known/oauth-protected-resource/mcp")
    def resource_metadata():
        return jsonify({"resource": resource_uri,
            "authorization_servers": [issuer.rstrip("/")],
            "bearer_methods_supported": ["header"], "scopes_supported": sorted(_SCOPES)})

    @bp.post("/oauth/register")
    def register_client():
        if request.content_length is not None and request.content_length > 16384:
            return jsonify({"error": "invalid_client_metadata"}), 413
        if not rate("register", 8):
            return jsonify({"error": "temporarily_unavailable"}), 429
        data = request.get_json(silent=True) or {}
        try:
            if (data.get("token_endpoint_auth_method", "none") != "none"
                    or data.get("grant_types", ["authorization_code", "refresh_token"])
                       != ["authorization_code", "refresh_token"]
                    or data.get("response_types", ["code"]) != ["code"]):
                raise ValueError("client_registration_invalid")
            client = oauth_store.create_client(data.get("client_name", "MCP Client"),
                                               data.get("redirect_uris"))
        except (ValueError, TypeError):
            audit_oauth("oauth.client_registration", "denied")
            return jsonify({"error": "invalid_client_metadata"}), 400
        audit_oauth("oauth.client_registration", "allowed", client_id=client.client_id)
        return jsonify({"client_id": client.client_id,
            "client_id_issued_at": int(time.time()), "client_name": client.name,
            "redirect_uris": list(client.redirect_uris), "token_endpoint_auth_method": "none",
            "grant_types": list(client.grant_types), "response_types": list(client.response_types)}), 201

    @bp.get("/oauth/authorize")
    @bp.post("/oauth/authorize")
    def authorize():
        if (len(request.query_string) > 8192
                or request.method == "POST" and request.content_length is not None
                and request.content_length > 16384):
            return "", 413
        bind_flow_correlation(request.values.get("state"))
        if request.method == "POST":
            audit_oauth("auth.oauth_consent_post_received", "received",
                category="authentication",
                metadata={"oauth_stage": "consent_post_received",
                          "correlation_source": "state" if getattr(
                              g, "external_oauth_correlation_source", "") == "state"
                              else "request"})
        if not rate("authorize", 20):
            abort(429)
        identity = identity_service.current_identity()
        if identity is None or identity.authenticated is not True:
            target = request.full_path
            if not target.startswith("/oauth/authorize?") or target.startswith("//"):
                abort(400)
            session["external_oauth_return"] = target
            if current_app.extensions.get("47flare.google_oidc.enabled"):
                return redirect("/dashboard/login/google", code=303)
            return redirect("/dashboard/login", code=303)
        session.pop("external_oauth_return", None)
        version = live_session_version(identity)
        session_hash = browser_session_hash(identity)
        if version is None or session_hash is None:
            abort(401)
        try:
            grant = server.get_consent_grant(end_user=OAuthPrincipal(
                identity.subject_id, identity.role, version, session_hash, ()))
        except Exception as exc:
            # Do not log OAuth parameters, session data, or exception text. The
            # exception class is sufficient to distinguish parser/provider
            # rejection when diagnosing a real browser authorization request.
            exception_type = type(exc).__name__
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", exception_type):
                exception_type = "UnknownError"
            oauth_error = getattr(exc, "error", None)
            if oauth_error not in {"invalid_client", "invalid_request", "invalid_scope",
                                   "unsupported_response_type", "temporarily_unavailable"}:
                oauth_error = "unavailable"
            correlation_id = getattr(g, "external_oauth_correlation_id", None)
            lookup_reason = getattr(g, "external_oauth_client_lookup_reason", None)
            reason_code = lookup_reason if lookup_reason in {
                "oauth_client_not_registered", "oauth_client_revoked",
                "oauth_client_expired", "oauth_client_id_invalid"} else \
                "oauth_client_authentication_failed" if oauth_error == "invalid_client" else \
                "authorization_request_invalid"
            current_app.logger.warning(
                "mcp_oauth_consent_request_rejected correlation_id=%s "
                "exception_type=%s oauth_error=%s reason_code=%s",
                correlation_id, exception_type, oauth_error, reason_code,
            )
            audit_oauth("auth.oauth_consent_request", "denied",
                        client_id=request.values.get("client_id"),
                        category="authentication", reason_code=reason_code,
                        correlation_id=correlation_id,
                        metadata={"oauth_stage": "client_validation_denied",
                                  "correlation_source": getattr(
                                      g, "external_oauth_correlation_source", "request")})
            return "Pedido OAuth inválido.", 400
        client = grant.request.client
        audit_oauth("auth.oauth_client_validation", "validated",
            client_id=client.client_id, category="authentication",
            metadata={"oauth_stage": "client_validated",
                      "correlation_source": getattr(
                          g, "external_oauth_correlation_source", "request")})
        accounts = allowed_accounts(identity)
        account_ids = {row.get("account_id", row.get("id")) for row in accounts}
        if request.method == "GET":
            token = secrets.token_urlsafe(32)
            session["external_oauth_csrf"] = token
            requested = set((grant.request.scope or "").split())
            if not requested or not requested <= _SCOPES or not accounts:
                abort(403)
            callback_origin = _redirect_uri_csp_origin(grant.redirect_uri)
            if callback_origin is None:
                abort(400)
            # The dashboard's shared CSP hook adds this origin only to this
            # validated OAuth consent document; redirects remain constrained
            # to the callback selected by the authorization request.
            g.core_oauth_form_action_origin = callback_origin
            from flask import render_template_string
            return render_template_string("""<!doctype html><html lang=\"pt-PT\"><meta charset=\"utf-8\">
<title>Autorizar integração MCP</title><main><h1>Autorizar {{ client.name }}</h1>
<p>Destinos de redirecionamento registados para este cliente:</p>
<ul>{% for uri in client.redirect_uris %}<li><code>{{ uri }}</code></li>{% endfor %}</ul>
<p>Permissões pedidas:</p><ul>{% for scope in scopes %}<li><code>{{ scope }}</code> — {{ scope_labels[scope] }}</li>{% endfor %}</ul>
<p>O acesso fica limitado às contas selecionadas e às permissões efetivas do Core.</p>
<form method=post action=\"{{ form_action }}\"><input type=hidden name=csrf value=\"{{ csrf }}\">
{% for key, value in oauth_params %}<input type=hidden name=\"{{ key }}\" value=\"{{ value }}\">{% endfor %}
{% for account in accounts %}<label><input type=checkbox name=account_id value=\"{{ account.id }}\">{{ account.name }}</label><br>{% endfor %}
<button name=decision value=allow>Autorizar permissões selecionadas</button><button name=decision value=deny>Recusar</button></form></main></html>""",
                client=client, csrf=token,
                scopes=sorted(requested),
                scope_labels={"mcp:read": "consultar dados autorizados",
                              "mcp:write": "criar e atualizar recursos",
                              "mcp:execute": "executar operações",
                              "mcp:delete": "eliminar ou arquivar recursos",
                              "mcp:admin": "gerir operações administrativas disponíveis"},
                form_action=request.path,
                oauth_params=[(key, value) for key, value in request.args.items(multi=True)
                              if key not in {"account_id", "decision", "csrf"}],
                accounts=[{"id": row.get("account_id", row.get("id")), "name": row["name"]}
                          for row in accounts if row.get("account_id", row.get("id"))])
        supplied_csrf = request.form.get("csrf", "")
        expected_csrf = session.pop("external_oauth_csrf", "")
        if not expected_csrf or not hmac.compare_digest(expected_csrf, supplied_csrf):
            reason = "csrf_missing" if not expected_csrf or not supplied_csrf else "csrf_mismatch"
            audit_oauth("auth.oauth_consent_validation", "denied",
                client_id=client.client_id, category="authentication",
                reason_code=reason,
                metadata={"oauth_stage": "consent_validated",
                          "correlation_source": getattr(
                              g, "external_oauth_correlation_source", "request")})
            audit_oauth("oauth.consent", "denied", category="consent",
                        reason_code=reason)
            abort(400)
        if request.form.get("decision") != "allow":
            from authlib.oauth2.rfc6749 import AccessDeniedError
            audit_oauth("oauth.consent", "denied",
                        client_id=grant.request.client.client_id, category="consent")
            audit_oauth("auth.oauth_consent_validation", "denied",
                client_id=client.client_id, category="authentication",
                metadata={"oauth_stage": "consent_validated",
                          "correlation_source": getattr(
                              g, "external_oauth_correlation_source", "request")})
            try:
                grant.create_authorization_response(grant.redirect_uri, None)
            except AccessDeniedError as exc:
                response = with_authorization_issuer(
                    server.handle_error_response(grant.request, exc),
                    state=grant.request.payload.state)
                log_authorization_response(
                    response, expected_state=grant.request.payload.state)
                return response
        chosen = tuple(sorted(set(request.form.getlist("account_id"))))
        if not chosen:
            audit_oauth("auth.oauth_consent_validation", "denied",
                client_id=client.client_id, category="authentication",
                reason_code="account_selection_empty",
                metadata={"oauth_stage": "consent_validated",
                          "correlation_source": getattr(
                              g, "external_oauth_correlation_source", "request")})
            audit_oauth("oauth.consent", "denied", client_id=client.client_id,
                        category="consent", reason_code="account_selection_empty")
            abort(403)
        if not set(chosen) <= account_ids:
            audit_oauth("auth.oauth_consent_validation", "denied",
                client_id=client.client_id, category="authentication",
                reason_code="account_selection_unavailable",
                metadata={"oauth_stage": "consent_validated",
                          "correlation_source": getattr(
                              g, "external_oauth_correlation_source", "request")})
            audit_oauth("oauth.consent", "denied", client_id=client.client_id,
                        category="consent", reason_code="account_selection_unavailable")
            abort(403)
        audit_oauth("auth.oauth_consent_validation", "validated",
            client_id=client.client_id, category="authentication",
            metadata={"oauth_stage": "consent_validated",
                      "account_count": len(chosen),
                      "correlation_source": getattr(
                          g, "external_oauth_correlation_source", "request")})
        grant_user = OAuthPrincipal(identity.subject_id, identity.role, version,
                                     session_hash, chosen)
        response = with_authorization_issuer(server.handle_response(
            *grant.create_authorization_response(grant.redirect_uri, grant_user)),
            state=grant.request.payload.state)
        for selected_account in chosen:
            audit_oauth("oauth.consent", "allowed", client_id=client.client_id,
                        account_id=selected_account, category="consent")
        log_authorization_response(
            response, expected_state=grant.request.payload.state)
        return response

    @bp.post("/oauth/token")
    def token():
        if request.content_length is not None and request.content_length > 16384:
            return jsonify({"error": "invalid_request"}), 413
        grant_type = request.form.get("grant_type")
        flow_id = (oauth_store.flow_correlation_for_code(request.form.get("code"))
                   if grant_type == "authorization_code" else
                   oauth_store.flow_correlation_for_token(request.form.get("refresh_token"))
                   if grant_type == "refresh_token" else None)
        if flow_id:
            g.external_oauth_correlation_id = flow_id
            g.external_oauth_correlation_source = (
                "authorization_code" if grant_type == "authorization_code"
                else "refresh_token")
        if not rate("token", 30):
            return jsonify({"error": "temporarily_unavailable"}), 429
        response = server.create_token_response()
        token_error = response.get_json(silent=True) or {}
        error_code = token_error.get("error")
        lookup_reason = getattr(g, "external_oauth_client_lookup_reason", None)
        reason_code = (lookup_reason if lookup_reason in {
            "oauth_client_not_registered", "oauth_client_revoked",
            "oauth_client_expired", "oauth_client_id_invalid"}
            else "oauth_client_authentication_failed") if error_code == "invalid_client" else None
        stage = ("token_exchange" if grant_type == "authorization_code"
                 else "refresh_exchange" if grant_type == "refresh_token"
                 else "token_exchange")
        audit_oauth("auth.oauth_token_exchange",
                    "allowed" if response.status_code == 200 else "denied",
                    client_id=request.form.get("client_id"), category="authentication",
                    reason_code=reason_code,
                    metadata={"oauth_stage": stage,
                              "status_code": response.status_code,
                              "correlation_source": getattr(
                                  g, "external_oauth_correlation_source", "request")})
        return response

    @bp.post("/oauth/revoke")
    def revoke():
        if request.content_length is not None and request.content_length > 8192:
            return "", 413
        if not rate("revoke", 30):
            return jsonify({"error": "temporarily_unavailable"}), 429
        raw = request.form.get("token", "")
        flow_id = oauth_store.flow_correlation_for_token(raw)
        if flow_id:
            g.external_oauth_correlation_id = flow_id
            g.external_oauth_correlation_source = "access_token"
        client = oauth_store.client(request.form.get("client_id", ""))
        item = oauth_store.token(raw) if raw else None
        if item and client and item.client_id == client.client_id:
            oauth_store.revoke_family(item.family_id)
        audit_oauth("auth.oauth_token_revoke", "allowed",
                    client_id=client.client_id if client else request.form.get("client_id"),
                    category="authentication",
                    metadata={"oauth_stage": "token_exchange",
                              "correlation_source": getattr(
                                  g, "external_oauth_correlation_source", "request")})
        return "", 200, {"Cache-Control": "no-store"}

    def require_oauth_admin():
        manager = current_app.extensions.get("47flare.plugin_manager")
        if manager is None:
            abort(503)
        identity = manager.services.identity.current_identity()
        if identity is None or identity.authenticated is not True:
            abort(401)
        if identity.role != "superadmin":
            abort(403)
        try:
            decision = manager.services.authorization.authorize(
                AuthorizationRequest(identity=identity, permission="admin:core"))
        except Exception:
            abort(403)
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            abort(403)
        return identity

    @bp.get("/dashboard/admin/core/mcp-oauth-test-clients")
    def oauth_test_clients_page():
        require_oauth_admin()
        if csrf is None:
            abort(503)
        clients = oauth_store.test_clients()
        response = current_app.make_response(render_template_string("""<!doctype html>
<html lang="pt-PT"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Clientes OAuth MCP de teste</title><main><h1>Clientes OAuth MCP de teste</h1>
<p>Esta página lista apenas registos DCR com o prefixo de validação DEV. Revogar invalida os tokens e códigos ainda pendentes e desativa o registo.</p>
{% if request.args.get('revoked') == '1' %}<p role="status">Registo de teste revogado.</p>{% endif %}
{% for client in clients %}<section><h2>{{ client.client_name }}</h2>
<p>Criado (Unix UTC): {{ client.created_at }} · Última utilização (Unix UTC): {{ client.last_used_at }}</p>
<form method="post" action="/dashboard/admin/core/mcp-oauth-test-clients/{{ client.client_id }}/revoke">
<input type="hidden" name="csrf" value="{{ csrf_token }}"><button type="submit">Revogar este cliente de teste</button></form></section>
{% else %}<p>Não existem clientes OAuth de teste ativos.</p>{% endfor %}</main></html>""",
            clients=clients, csrf_token=csrf.token()))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @bp.post("/dashboard/admin/core/mcp-oauth-test-clients/<client_id>/revoke")
    def revoke_test_client(client_id):
        require_oauth_admin()
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        found, changed = oauth_store.revoke_test_client(client_id)
        if not found:
            abort(404)
        if changed:
            audit_oauth("oauth.test_client_cleanup", "revoked",
                        client_id=client_id, category="revocation")
        return redirect("/dashboard/admin/core/mcp-oauth-test-clients?revoked=1", code=303)

    def account_lookup_admin():
        """Require a live Superadmin session and current account-view authority."""
        identity = identity_service.current_identity()
        version = live_session_version(identity) if identity is not None else None
        if (identity is None or identity.authenticated is not True
                or identity.role != "superadmin" or type(version) is not int):
            abort(401 if identity is None else 403)
        admin = auth_store.get_active_admin(identity.subject_id)
        if not admin or admin["session_version"] != version:
            abort(403)
        request_ = AuthorizationRequest(identity, "admin:accounts:view")
        try:
            decision = local_authorization.authorize_admin_subject(
                identity.subject_id, version, request_)
        except Exception:
            decision = None
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            abort(403)
        return identity, version

    def account_lookup_audit(identity, outcome, correlation_id):
        if adapter.action_store is None:
            abort(503)
        try:
            audit.emit("assistant_action_account_context_lookup", {
                "actor_ref": adapter.action_store._mac(
                    "account-context-lookup-actor", identity.subject_id),
                "outcome": outcome,
                "correlation_id": correlation_id,
            })
        except Exception:
            abort(503)

    def flush_account_context_audit_outbox():
        """Deliver durable selection outcomes before serving any MCP request."""
        if adapter.action_store is None:
            return True
        try:
            pending = adapter.action_store.pending_oauth_account_context_audit()
            for item in pending:
                event_ref = item["event_ref"]
                audit.emit("assistant_action_account_context_lookup", {
                    "event_ref": event_ref,
                    "actor_ref": item["actor_ref"],
                    "client_ref": item["client_ref"],
                    "family_ref": item["family_ref"],
                    "account_ref": item["account_ref"],
                    "outcome": item["outcome"],
                    "correlation_id": item["correlation_id"],
                })
                if not adapter.action_store.mark_oauth_account_context_audit_delivered(
                        event_ref):
                    return False
            return True
        except Exception:
            return False

    def flush_assistant_action_target_audit_outbox():
        """Deliver target-binding outcomes persisted atomically with the ticket."""
        if adapter.action_store is None:
            return True
        try:
            for item in adapter.action_store.pending_assistant_action_target_audit():
                audit.emit("assistant_action_target_selection", item)
                if not adapter.action_store.mark_assistant_action_target_audit_delivered(
                        item["event_ref"]):
                    return False
            return True
        except Exception:
            return False

    def account_lookup_families(identity, version, account_id, nonce, expires_at):
        try:
            families = oauth_store.active_families_for_subject(
                identity.subject_id, identity.role, version)
        except Exception:
            abort(503)
        result = []
        for family in families:
            if (family.get("subject_id") != identity.subject_id
                    or family.get("role") != "superadmin"
                    or family.get("session_version") != version
                    or account_id not in family.get("account_ids", ())
                    or "mcp:read" not in str(family.get("scope", "")).split()
                    or not oauth_store.family_is_active(
                        family.get("family_id"), family.get("client_id"))):
                continue
            if store.account_is_active(account_id) is not True:
                continue
            try:
                context = account_context(account_id)
            except Exception:
                context = None
            if not isinstance(context, ClientContext):
                continue
            selector = adapter.action_store.account_context_lookup_selector(
                family_id=family["family_id"], client_id=family["client_id"],
                actor_id=identity.subject_id, session_version=version,
                account_id=account_id, nonce=nonce, expires_at=expires_at)
            if selector is not None:
                result.append({"client_name": family["client_name"],
                               "selector": selector})
        return tuple(result)

    def selected_account_context_is_live(identity, version):
        """Return only whether this actor has a currently valid MCP selection."""
        if adapter.action_store is None:
            return False
        try:
            families = oauth_store.active_families_for_subject(
                identity.subject_id, identity.role, version)
            for family in families:
                family_id = family.get("family_id")
                client_id = family.get("client_id")
                if (family.get("subject_id") != identity.subject_id
                        or family.get("role") != "superadmin"
                        or family.get("session_version") != version
                        or "mcp:read" not in str(family.get("scope", "")).split()
                        or not oauth_store.family_is_active(family_id, client_id)):
                    continue
                account_id = adapter.action_store.selected_oauth_account_context(
                    family_id=family_id, client_id=client_id,
                    actor_id=identity.subject_id, session_version=version,
                    require_audit=True)
                if (account_id not in family.get("account_ids", ())
                        or store.account_is_active(account_id) is not True):
                    continue
                context = account_context(account_id)
                if not isinstance(context, ClientContext):
                    continue
                request_ = AuthorizationRequest(identity, "admin:accounts:view",
                    client=context, resource_id=account_id, resource_type="account")
                decision = local_authorization.authorize_admin_subject(
                    identity.subject_id, version, request_)
                if isinstance(decision, AuthorizationDecision) and decision.allowed is True:
                    return True
        except Exception:
            return False
        return False

    @bp.route("/dashboard/admin/core/mcp-account-context", methods=["GET", "POST"])
    def mcp_account_context_lookup_page():
        """Find one active account by exact name and bind it to a consented MCP family.

        The account lookup never returns a directory/list to the browser or MCP
        model. The only account selector is a short-lived HMAC handle bound to
        this Superadmin session and a family that already consented to the account.
        """
        identity, version = account_lookup_admin()
        if csrf is None or adapter.action_store is None:
            abort(503)
        if not flush_account_context_audit_outbox():
            abort(503)
        outcome = request.args.get("selected") == "1"
        families = ()
        status = "selected" if outcome else ""
        name = ""
        if request.method == "POST":
            if request.content_length is not None and request.content_length > 4096:
                abort(413)
            if csrf.validate_current_request() is not True:
                abort(400)
            if not oauth_store.allow("account_context_lookup", identity.subject_id,
                                     limit=12, window=60):
                abort(429)
            name = request.form.get("account_name", "")
            if (not isinstance(name, str) or not name or len(name) > 160
                    or name != name.strip()):
                abort(400)
            correlation_id = secrets.token_hex(16)
            nonce = session.get("mcp_account_lookup_nonce")
            nonce_expires = session.get("mcp_account_lookup_expires")
            if request.form.get("lookup") == "1":
                try:
                    matches = store.active_account_matches_exact(name)
                except Exception:
                    account_lookup_audit(identity, "lookup_unavailable", correlation_id)
                    abort(503)
                if len(matches) == 0:
                    session.pop("mcp_account_lookup_nonce", None)
                    session.pop("mcp_account_lookup_expires", None)
                    account_lookup_audit(identity, "no_match", correlation_id)
                    status = "no_match"
                elif len(matches) != 1:
                    session.pop("mcp_account_lookup_nonce", None)
                    session.pop("mcp_account_lookup_expires", None)
                    account_lookup_audit(identity, "ambiguous", correlation_id)
                    status = "ambiguous"
                else:
                    match = matches[0]
                    account_id = match.get("id")
                    if (not isinstance(account_id, str) or not account_id
                            or store.account_is_active(account_id) is not True):
                        account_lookup_audit(identity, "account_unavailable", correlation_id)
                        abort(404)
                    nonce_expires = int(time.time()) + 300
                    try:
                        nonce = adapter.action_store.issue_account_context_lookup_nonce(
                            actor_id=identity.subject_id, session_version=version,
                            ttl_seconds=300)
                    except Exception:
                        account_lookup_audit(identity, "nonce_unavailable", correlation_id)
                        abort(503)
                    session["mcp_account_lookup_nonce"] = nonce
                    session["mcp_account_lookup_expires"] = nonce_expires
                    families = account_lookup_families(
                        identity, version, account_id, nonce, nonce_expires)
                    account_lookup_audit(identity,
                        "unique_consent_available" if families else "unique_consent_missing",
                        correlation_id)
                    status = "unique" if families else "consent_missing"
            elif request.form.get("select") == "1":
                if (not isinstance(nonce, str) or not nonce
                        or type(nonce_expires) is not int
                        or nonce_expires <= int(time.time())):
                    abort(404)
                try:
                    matches = store.active_account_matches_exact(name)
                except Exception:
                    account_lookup_audit(identity, "lookup_unavailable", correlation_id)
                    abort(503)
                if len(matches) != 1:
                    session.pop("mcp_account_lookup_nonce", None)
                    session.pop("mcp_account_lookup_expires", None)
                    account_lookup_audit(identity,
                        "ambiguous" if len(matches) > 1 else "no_match", correlation_id)
                    abort(404)
                match = matches[0]
                account_id = match.get("id")
                selector = request.form.get("selector", "")
                candidates = account_lookup_families(
                    identity, version, account_id, nonce, nonce_expires)
                selected = next((item for item in candidates
                                 if hmac.compare_digest(item["selector"], selector)), None)
                if selected is None:
                    account_lookup_audit(identity, "selection_denied", correlation_id)
                    abort(403)
                family = next((item for item in oauth_store.active_families_for_subject(
                    identity.subject_id, "superadmin", version)
                    if hmac.compare_digest(adapter.action_store.account_context_lookup_selector(
                        family_id=item.get("family_id", ""),
                        client_id=item.get("client_id", ""),
                        actor_id=identity.subject_id, session_version=version,
                        account_id=account_id, nonce=nonce,
                        expires_at=nonce_expires) or "", selector)), None)
                if (family is None
                        or account_id not in family.get("account_ids", ())
                        or not oauth_store.family_is_active(
                            family.get("family_id"), family.get("client_id"))
                        or store.account_is_active(account_id) is not True):
                    account_lookup_audit(identity, "selection_stale", correlation_id)
                    abort(403)
                try:
                    context = account_context(account_id)
                except Exception:
                    context = None
                if not isinstance(context, ClientContext):
                    account_lookup_audit(identity, "authorization_changed", correlation_id)
                    abort(403)
                try:
                    consumed = adapter.action_store.consume_account_context_lookup_nonce(
                        nonce=nonce, actor_id=identity.subject_id,
                        session_version=version)
                except Exception:
                    account_lookup_audit(identity, "unavailable", correlation_id)
                    abort(503)
                if consumed is not True:
                    account_lookup_audit(identity, "selection_replayed_or_expired",
                                          correlation_id)
                    abort(403)
                # This is deliberately an attempt event, emitted before binding;
                # an audit failure therefore cannot leave a newly selected context.
                account_lookup_audit(identity, "selection_attempted", correlation_id)
                expires_at = min(int(family["expires_at"]),
                                 int(time.time()) + 30 * 86400)
                if not adapter.action_store.select_oauth_account_context(
                        family_id=family["family_id"], client_id=family["client_id"],
                        actor_id=identity.subject_id, session_version=version,
                        account_id=account_id, expires_at=expires_at,
                        audit_correlation_id=correlation_id):
                    account_lookup_audit(identity, "selection_binding_failed", correlation_id)
                    abort(503)
                if not flush_account_context_audit_outbox():
                    abort(503)
                session.pop("mcp_account_lookup_nonce", None)
                session.pop("mcp_account_lookup_expires", None)
                return redirect(request.path + "?selected=1", code=303)
            else:
                abort(400)

        selected_page = (status == "selected"
                         and selected_account_context_is_live(identity, version))
        if status == "selected" and not selected_page:
            status = "selection_unavailable"
        response = current_app.make_response(render_template_string("""<!doctype html>
<html lang="pt-PT"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Contexto MCP do Mission Control</title><main><h1>Selecionar conta para MCP</h1>
{% if selected_page %}<p role="status">Contexto selecionado. O Core continua a validar autorização e consentimento em cada pedido.</p>
{% else %}<p>Pesquisa apenas por nome exato. O resultado não lista outras contas nem revela identificadores.</p>
{% if status == 'selection_unavailable' %}<p role="status">Não foi possível confirmar um contexto MCP ativo. Volta a selecionar uma conta autorizada.</p>{% endif %}
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token }}">
<label>Nome exato da conta <input name="account_name" maxlength="160" required value="{{ name }}"></label>
<input type="hidden" name="lookup" value="1"><button type="submit">Procurar correspondência exata</button></form>
{% if status == 'no_match' %}<p role="status">Não foi encontrada uma conta ativa com esse nome exato.</p>{% endif %}
{% if status == 'ambiguous' %}<p role="status">O nome exato corresponde a mais do que uma conta. Não foi selecionada nenhuma.</p>{% endif %}
{% if status == 'consent_missing' %}<p role="status">A conta existe, mas nenhuma família MCP ativa já consentiu essa conta. Não foi alterado o consentimento.</p>{% endif %}
{% if status == 'unique' %}<section><h2>Correspondência única</h2><p>Conta: {{ name }}</p>
<p>Escolhe uma integração ativa cujo consentimento já inclua esta conta.</p>
{% for family in families %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token }}">
<input type="hidden" name="account_name" value="{{ name }}">
<input type="hidden" name="select" value="1"><input type="hidden" name="selector" value="{{ family.selector }}">
<button type="submit">Usar com {{ family.client_name }}</button></form>{% endfor %}</section>{% endif %}
{% endif %}</main></html>""", selected_page=selected_page, status=status,
            name=name, families=families, csrf_token=csrf.token()))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def action_account_context_choices(identity):
        version = live_session_version(identity) if identity is not None else None
        if (identity is None or identity.authenticated is not True
                or identity.role != "client"
                or type(version) is not int):
            return (), {}
        try:
            permitted = allowed_accounts(identity)
            permitted_by_id = {
                row.get("account_id", row.get("id")): row.get("name", "")
                for row in permitted
                if isinstance(row, dict)
                and isinstance(row.get("account_id", row.get("id")), str)
            }
            families = oauth_store.active_families_for_subject(
                identity.subject_id, identity.role, version)
        except Exception:
            return (), {}
        result, selector_map = [], {}
        for family in families:
            if (family.get("subject_id") != identity.subject_id
                    or family.get("role") != identity.role
                    or family.get("session_version") != version
                    or "mcp:read" not in str(family.get("scope", "")).split()
                    or not oauth_store.family_is_active(
                        family.get("family_id"), family.get("client_id"))):
                continue
            if identity.role == "client":
                if not store.validate_client_session_hash(
                        identity.subject_id, version, family.get("session_hash"),
                        max_age_seconds=4 * 60 * 60):
                    continue
            elif identity.role == "superadmin":
                admin = auth_store.get_active_admin(identity.subject_id)
                if not admin or admin["session_version"] != version:
                    continue
            family_selector = hmac.new(
                rate_key, b"assistant-action-family-selector-v1\0" +
                (family["family_id"] + "\0" + family["client_id"] + "\0" +
                 identity.subject_id).encode("utf-8", "strict"),
                hashlib.sha256).hexdigest()
            accounts = []
            for account_id in family["account_ids"]:
                if account_id not in permitted_by_id or store.account_is_active(account_id) is not True:
                    continue
                account_selector = hmac.new(
                    rate_key, b"assistant-action-account-selector-v1\0" +
                    (family["family_id"] + "\0" + identity.subject_id + "\0" +
                     account_id).encode("utf-8", "strict"), hashlib.sha256).hexdigest()
                selector_map[(family_selector, account_selector)] = (family, account_id)
                accounts.append({"selector": account_selector,
                                 "name": permitted_by_id[account_id]})
            if accounts:
                result.append({"selector": family_selector,
                    "client_name": family["client_name"],
                    "redirect_uris": family["redirect_uris"],
                    "accounts": accounts})
        return tuple(result), selector_map

    @bp.route("/dashboard/assistant-actions/account-context", methods=["GET", "POST"])
    def assistant_action_account_context_page():
        if csrf is None or adapter.action_store is None:
            abort(503)
        identity = identity_service.current_identity()
        if (identity is not None and identity.authenticated is True
                and identity.role == "superadmin"):
            return redirect("/dashboard/admin/core/mcp-account-context", code=303)
        choices, selector_map = action_account_context_choices(identity)
        if not choices:
            abort(401 if identity is None else 403)
        if request.method == "POST":
            if csrf.validate_current_request() is not True:
                abort(400)
            family_selector = request.form.get("family", "")
            account_selector = request.form.get("account", "")
            selected = selector_map.get((family_selector, account_selector))
            if selected is None:
                abort(403)
            family, account_id = selected
            version = live_session_version(identity)
            if (version != family["session_version"]
                    or identity.subject_id != family["subject_id"]
                    or identity.role != family["role"]
                    or account_id not in family["account_ids"]
                    or store.account_is_active(account_id) is not True
                    or not oauth_store.family_is_active(
                        family["family_id"], family["client_id"])):
                abort(403)
            correlation_id = secrets.token_hex(16)
            audit_reference = lambda value: hmac.new(
                rate_key, b"47flare-assistant-action-audit-v1\0" +
                value.encode("utf-8", "strict"), hashlib.sha256).hexdigest()
            try:
                audit.emit("assistant_action_account_context_selection_requested", {
                    "actor_ref": audit_reference(identity.subject_id),
                    "client_ref": audit_reference(family["client_id"]),
                    "account_ref": audit_reference(account_id),
                    "correlation_id": correlation_id,
                })
            except Exception:
                abort(503)
            expires_at = min(int(family["expires_at"]), int(time.time()) + 30 * 86400)
            if not adapter.action_store.select_oauth_account_context(
                    family_id=family["family_id"], client_id=family["client_id"],
                    actor_id=identity.subject_id, session_version=version,
                    account_id=account_id, expires_at=expires_at):
                abort(503)
            return redirect(request.path + "?selected=1", code=303)
        response = current_app.make_response(render_template_string("""<!doctype html>
<html lang="pt-PT"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Contexto do Mission Control</title><main><h1>Selecionar contexto do Mission Control</h1>
<p>Escolhe uma integração OAuth ativa e uma conta que já foi consentida. Esta seleção fica vinculada à sessão OAuth e é revalidada em cada pedido.</p>
{% if request.args.get('selected') == '1' %}<p role="status">Contexto selecionado.</p>{% endif %}
{% for family in choices %}<section><h2>{{ family.client_name }}</h2>
<h3>Destino autorizado do cliente</h3><ul>{% for uri in family.redirect_uris %}<li><code>{{ uri }}</code></li>{% endfor %}</ul>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token }}">
<input type="hidden" name="family" value="{{ family.selector }}">
<label>Conta consentida <select name="account" required>{% for account in family.accounts %}
<option value="{{ account.selector }}">{{ account.name }}</option>{% endfor %}</select></label>
<button type="submit">Usar este contexto</button></form></section>
{% endfor %}</main></html>""", choices=choices, csrf_token=csrf.token()))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @bp.get("/dashboard/assistant-actions/<operation_id>/confirm")
    def assistant_action_confirmation_page(operation_id):
        if csrf is None or adapter.action_store is None or adapter.action_runtime is None:
            abort(503)
        if not flush_assistant_action_target_audit_outbox():
            abort(503)
        identity = identity_service.current_identity()
        version = live_session_version(identity) if identity is not None else None
        if (identity is None or identity.authenticated is not True
                or not isinstance(version, int)):
            abort(401)
        if request.args.get("confirmed") == "1":
            if not adapter.action_store.confirmation_was_recorded(
                    operation_id, actor_id=identity.subject_id,
                    session_version=version):
                abort(404)
            response = current_app.make_response(render_template_string("""<!doctype html>
<html lang="pt-PT"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Confirmação registada</title><main><h1>Confirmação registada</h1>
<p role="status">A confirmação foi guardada. Podes regressar ao cliente MCP.</p>
</main></html>"""))
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response
        pending = adapter.action_store.pending_for_approval(
            operation_id, actor_id=identity.subject_id, session_version=version)
        if pending is None:
            abort(404)
        action = adapter.action_runtime.broker.actions.get(pending.get("action_id"))
        if action is None or action.version != pending.get("action_version"):
            abort(404)
        provider = adapter.resource_authorization
        target_action = bool(provider is not None
                             and provider.assistant_action_uses_targets(action))
        targets = _pending_authorized_targets(pending) if target_action else None
        try:
            authorized = (action_confirmation_authorizer is not None
                         and action_confirmation_authorizer(identity, action, pending) is True)
        except Exception:
            authorized = False
        if not authorized:
            # Keep the denial indistinguishable from an absent/expired ticket;
            # never render its encrypted parameter payload after authority loss.
            abort(404)
        details = {
            "action": action.id, "action_version": action.version,
            "operation": action.operation,
            "parameters": redact_write_only_parameters(
                action.parameters, pending.get("parameters") or {}),
            "expires_at": pending.get("expires_at"),
        }
        if target_action:
            source = _confirmed_source_projection(action, targets)
            details["source"] = source or {
                "type": action.resource_type,
                "label": None,
                "reference": pending.get("resource_id"),
                "label_status": "id_only",
            }
            if targets is not None:
                source_target = targets.for_slot("source")
                destination_target = targets.for_slot("destination")
                source_account = store.active_account_target_summary(
                    source_target.account_id)
                target_policy = provider.assistant_action_target_binding(action)
                details["source_account"] = {
                    "label": (source_account.get("name")
                              if isinstance(source_account, dict) else None),
                    "reference": source_target.account_id,
                }
                details["destination"] = {
                    "label": pending.get("destination_label"),
                    "reference": destination_target.account_id,
                }
                details["relation"] = (target_policy.relation_type
                                       if target_policy is not None else None)
            details["parameters"] = "Parâmetros exatos vinculados ao pedido MCP; não são apresentados como seletores de autorização."
        if pending.get("confirmation_class") == "privileged":
            if action.id == "core.customers.create":
                details["impact"] = (
                    "Esta operação cria uma conta de cliente, atribui-lhe o package "
                    "indicado e cria a associação de gestor. Confirmação privilegiada; política "
                    + str(pending.get("confirmation_policy_revision", "")))
            else:
                details["impact"] = (
                    "Esta associação concede à conta de destino acesso ao recurso. "
                    "Confirmação privilegiada; política "
                    + str(pending.get("confirmation_policy_revision", "")))
        response = current_app.make_response(render_template_string("""<!doctype html>
<html lang="pt-PT"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Confirmar operação</title><main><h1>Confirmar operação</h1>
<p>{{ action.name['pt'] }} / {{ action.name['en'] }}</p>
<p>Operação: <code>{{ action.operation }}</code> · Risco: <code>{{ action.risk }}</code></p>
{% if impact %}<p role="note">{{ impact }}</p>{% endif %}
<p>A confirmação autoriza apenas esta operação e estes parâmetros. A execução volta a verificar a autorização atual.</p>
<pre>{{ details }}</pre>
{% if target_action and not targets %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token }}">
<label>Conta de destino já consentida <input name="destination_name" maxlength="160" required autocomplete="off"></label>
<button type="submit">Validar destino</button></form>
{% elif request.args.get('confirmed') == '1' %}<p role="status">Confirmação registada. Regressa ao cliente MCP para concluir a execução.</p>
{% else %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token }}">
<button type="submit">Confirmar esta operação</button></form>{% endif %}</main></html>""",
            action=action, details=json.dumps(details, ensure_ascii=False,
                                              sort_keys=True, indent=2),
            impact=details.get("impact"),
            target_action=target_action, targets=targets,
            csrf_token=csrf.token()))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @bp.post("/dashboard/assistant-actions/<operation_id>/confirm")
    def approve_assistant_action(operation_id):
        if csrf is None or adapter.action_store is None or adapter.action_runtime is None:
            abort(503)
        if csrf.validate_current_request() is not True:
            abort(400)
        if not flush_assistant_action_target_audit_outbox():
            abort(503)
        identity = identity_service.current_identity()
        version = live_session_version(identity) if identity is not None else None
        if (identity is None or identity.authenticated is not True
                or not isinstance(version, int)):
            abort(401)
        pending = adapter.action_store.pending_for_approval(
            operation_id, actor_id=identity.subject_id, session_version=version)
        if pending is None:
            abort(404)
        action = adapter.action_runtime.broker.actions.get(pending.get("action_id"))
        if action is None or action.version != pending.get("action_version"):
            abort(404)
        if action_confirmation_authorizer is None:
            abort(503)
        provider = adapter.resource_authorization
        if (provider is not None and provider.assistant_action_uses_targets(action)
                and _pending_authorized_targets(pending) is None):
            destination_name = request.form.get("destination_name")
            if not bind_assistant_action_destination(
                    identity, version, action, pending, destination_name):
                if not flush_assistant_action_target_audit_outbox():
                    abort(503)
                abort(404)
            return redirect(request.path, code=303)
        try:
            allowed = action_confirmation_authorizer(identity, action, pending)
        except Exception:
            allowed = False
        if allowed is not True:
            abort(403)
        reference = adapter.action_runtime.broker.audit_reference
        try:
            audit.emit("assistant_action_confirmation_approval_attempt", {
                "actor_ref": reference(identity.subject_id),
                "operation_ref": reference(operation_id),
                "correlation_id": pending.get("correlation_id"),
            })
        except Exception:
            abort(503)
        if not adapter.action_store.approve_pending(
                operation_id, approver_actor_id=identity.subject_id,
                approver_session_version=version):
            abort(409)
        return redirect(request.path + "?confirmed=1", code=303)

    @bp.post("/oauth/introspect")
    def introspect():
        if request.content_length is not None and request.content_length > 8192:
            return jsonify({"error": "invalid_request"}), 413
        if not rate("introspect", 120):
            return jsonify({"error": "temporarily_unavailable"}), 429
        supplied = request.headers.get("Authorization", "")
        expected = "Bearer " + introspection_secret
        if not hmac.compare_digest(supplied, expected):
            return jsonify({"error": "unauthorized"}), 401
        item = oauth_store.token(request.form.get("token", ""), "access")
        principal = adapter._live_principal(item)
        if principal is None:
            return jsonify({"active": False}), 200, {"Cache-Control": "no-store"}
        return jsonify({"active": True, "sub": principal.identity.subject_id,
            "client_id": principal.client_id, "iss": issuer.rstrip("/"),
            "token_type": "Bearer",
            "exp": principal.expires_at, "scope": principal.scope,
            "aud": resource_uri,
            "role": principal.identity.role, "account_ids": list(principal.account_ids)}), 200, {
                "Cache-Control": "no-store"}

    @bp.post("/oauth/mcp/v1/tools/<tool_name>")
    def mcp_tool_call(tool_name):
        if not rate("mcp_tool", 120):
            return jsonify({"error": "temporarily_unavailable"}), 429
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            return jsonify({"error": "unauthorized"}), 401
        item = oauth_store.token(authorization[7:], "access")
        principal = adapter._live_principal(item)
        if principal is None or request.content_length and request.content_length > 32768:
            return jsonify({"error": "unauthorized"}), 401
        if not flush_account_context_audit_outbox():
            return jsonify({"error": "unavailable"}), 503
        try:
            output = adapter.call(item, tool_name, request.get_json(silent=True) or {})
        except PermissionError:
            return jsonify({"error": "forbidden"}), 403
        except Exception:
            current_app.logger.error("mcp_core_read_failed")
            return jsonify({"error": "unavailable"}), 503
        return jsonify(output), 200, {"Cache-Control": "no-store"}

    def action_response_status(result):
        return {"ok": 200, "completed": 200, "awaiting_confirmation": 202,
                "invalid_request": 400, "denied": 403, "rejected": 403,
                "unavailable": 503, "failed": 502}.get(result.get("status"), 503)

    def action_request_principal():
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            return None
        item = oauth_store.token(authorization[7:], "access")
        principal = adapter._live_principal(item)
        if principal is None or "mcp:read" not in principal.scope.split():
            return None
        return principal

    @bp.get("/oauth/mcp/v1/actions")
    def mcp_action_catalog():
        if not rate("mcp_action_catalog", 120):
            return jsonify({"error": "temporarily_unavailable"}), 429
        principal = action_request_principal()
        if principal is None:
            return jsonify({"error": "unauthorized"}), 401
        if not flush_account_context_audit_outbox():
            return jsonify({"error": "unavailable"}), 503
        if adapter.action_runtime is None:
            return jsonify({"error": "unavailable"}), 503
        token = _OAUTH_PRINCIPAL.set(principal)
        try:
            return jsonify(adapter.action_runtime.list_actions()), 200, {
                "Cache-Control": "no-store"}
        finally:
            _OAUTH_PRINCIPAL.reset(token)

    @bp.post("/oauth/mcp/v1/actions/<path:action_id>")
    def mcp_action_call(action_id):
        if not rate("mcp_action_call", 120):
            return jsonify({"error": "temporarily_unavailable"}), 429
        principal = action_request_principal()
        if principal is None or request.content_length and request.content_length > 32768:
            return jsonify({"error": "unauthorized"}), 401
        if not flush_account_context_audit_outbox():
            return jsonify({"error": "unavailable"}), 503
        if adapter.action_runtime is None:
            return jsonify({"error": "unavailable"}), 503
        token = _OAUTH_PRINCIPAL.set(principal)
        try:
            result = adapter.action_runtime.call_action(
                action_id, request.get_json(silent=True) or {})
        finally:
            _OAUTH_PRINCIPAL.reset(token)
        return jsonify(result), action_response_status(result), {"Cache-Control": "no-store"}

    @bp.post("/oauth/mcp/v1/actions/execute-approved")
    def mcp_execute_approved_action():
        if not rate("mcp_action_execute", 60):
            return jsonify({"error": "temporarily_unavailable"}), 429
        principal = action_request_principal()
        if principal is None or request.content_length and request.content_length > 4096:
            return jsonify({"error": "unauthorized"}), 401
        if not flush_account_context_audit_outbox():
            return jsonify({"error": "unavailable"}), 503
        if not flush_assistant_action_target_audit_outbox():
            return jsonify({"error": "unavailable"}), 503
        if adapter.action_runtime is None:
            return jsonify({"error": "unavailable"}), 503
        payload = request.get_json(silent=True)
        operation_id = payload.get("operation_id") if isinstance(payload, dict) else None
        token = _OAUTH_PRINCIPAL.set(principal)
        try:
            result = adapter.action_runtime.execute_approved(operation_id)
        finally:
            _OAUTH_PRINCIPAL.reset(token)
        return jsonify(result), action_response_status(result), {"Cache-Control": "no-store"}

    app.register_blueprint(bp)
    app.extensions["47flare.external_oauth.store"] = oauth_store
    app.extensions["47flare.external_oauth.server"] = server
    app.extensions["47flare.external_oauth.mcp_read_adapter"] = adapter
    app.extensions["47flare.external_oauth.assistant_action_runtime"] = adapter.action_runtime
    app.extensions["47flare.external_oauth.assistant_action_store"] = adapter.action_store
    return adapter
