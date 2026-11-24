"""Persistent, host-configured OAuth state storage for Core.

The host owns connection creation and schema lifecycle. Constructing either
adapter is side-effect free; ``prepare_schema`` is an explicit deployment or
test action and is never called implicitly by these classes.
"""
from __future__ import annotations

from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
import secrets

from flask import session


@dataclass(frozen=True)
class OAuthStateConsumeResult:
    consumed: bool
    nonce: str | None = None
    reason: str | None = None


class SQLiteOAuthStateStore:
    """SQLite state store with an injected zero-argument connection factory.

    Only digests of state and binding are stored. The nonce is retained for
    provider validation. Call ``prepare_schema`` explicitly before use.
    """

    TABLE = "core_oauth_state"

    def __init__(self, connection_factory: Callable, *, clock=None,
                 max_age_seconds: int = 300):
        if not callable(connection_factory):
            raise TypeError("connection_factory must be callable")
        if type(max_age_seconds) is not int or not 30 <= max_age_seconds <= 900:
            raise ValueError("OAuth state lifetime must be between 30 and 900 seconds")
        self._connect = connection_factory
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self.max_age_seconds = max_age_seconds

    def prepare_schema(self) -> None:
        """Create the table when explicitly requested by a host or a test."""
        with closing(self._connect()) as db:
            db.execute(
                f"CREATE TABLE IF NOT EXISTS {self.TABLE} ("
                "state_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL, "
                "binding_hash TEXT NOT NULL, issued_at REAL NOT NULL, "
                "expires_at REAL NOT NULL)"
            )
            db.commit()

    @staticmethod
    def _hash(value, label):
        if not isinstance(value, str) or not 32 <= len(value) <= 512:
            raise ValueError(f"OAuth {label} must be a bounded random string")
        return sha256(value.encode("utf-8")).hexdigest()

    @staticmethod
    def _valid_nonce(nonce):
        return isinstance(nonce, str) and 32 <= len(nonce) <= 512

    def _now(self):
        now = self._clock()
        if type(now) not in (int, float):
            raise ValueError("OAuth state clock must return a timestamp")
        return float(now)

    def store(self, state, nonce, binding_id, *, expires_at=None) -> None:
        state_hash = self._hash(state, "state")
        binding_hash = self._hash(binding_id, "binding")
        if not self._valid_nonce(nonce):
            raise ValueError("OAuth nonce must be a bounded random string")
        now = self._now()
        expiry = now + self.max_age_seconds if expires_at is None else expires_at
        if (type(expiry) not in (int, float) or expiry <= now
                or expiry > now + self.max_age_seconds):
            raise ValueError("OAuth state expiry is invalid")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(f"DELETE FROM {self.TABLE} WHERE expires_at <= ?", (now,))
                db.execute(
                    f"INSERT INTO {self.TABLE} "
                    "(state_hash,nonce,binding_hash,issued_at,expires_at) "
                    "VALUES(?,?,?,?,?)",
                    (state_hash, nonce, binding_hash, now, float(expiry)),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise

    def consume(self, state, binding_id) -> OAuthStateConsumeResult:
        result = self.consume_diagnostic(state, binding_id)
        return OAuthStateConsumeResult(result.consumed, result.nonce)

    def consume_diagnostic(self, state, binding_id) -> OAuthStateConsumeResult:
        """Consume state and return only a bounded diagnostic reason on failure."""
        try:
            state_hash = self._hash(state, "state")
            binding_hash = self._hash(binding_id, "binding")
        except ValueError:
            return OAuthStateConsumeResult(False, reason="invalid_state_format")
        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    f"SELECT nonce,binding_hash,issued_at,expires_at FROM {self.TABLE} "
                    "WHERE state_hash=?", (state_hash,),
                ).fetchone()
                if row is None:
                    db.commit()
                    return OAuthStateConsumeResult(False, reason="state_not_found")
                nonce, expected_binding, issued_at, expiry = row
                if now >= expiry or now < issued_at:
                    db.execute(f"DELETE FROM {self.TABLE} WHERE state_hash=?", (state_hash,))
                    db.commit()
                    return OAuthStateConsumeResult(False, reason="state_expired")
                if not compare_digest(expected_binding, binding_hash):
                    db.commit()
                    return OAuthStateConsumeResult(False, reason="binding_mismatch")
                db.execute(f"DELETE FROM {self.TABLE} WHERE state_hash=?", (state_hash,))
                db.commit()
            except Exception:
                db.rollback()
                raise
        if not self._valid_nonce(nonce):
            return OAuthStateConsumeResult(False, reason="invalid_nonce")
        return OAuthStateConsumeResult(True, nonce)

    def discard(self, state, binding_id) -> bool:
        try:
            state_hash = self._hash(state, "state")
            binding_hash = self._hash(binding_id, "binding")
        except ValueError:
            return False
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cursor = db.execute(
                    f"DELETE FROM {self.TABLE} WHERE state_hash=? AND binding_hash=?",
                    (state_hash, binding_hash),
                )
                db.commit()
                return cursor.rowcount == 1
            except Exception:
                db.rollback()
                raise


class FlaskSessionBoundOAuthStateStore:
    """Adapt the bound persistent store to Core's legacy ``store/consume`` API.

    OAuth states remain one-use records in the host store. A stable random
    binding per Flask session avoids growing the signed browser cookie for every
    authorization attempt; each state is still independently hashed and consumed.
    """

    SESSION_BINDING_KEY = "_core_oauth_session_binding"
    LEGACY_KEY_PREFIX = "_core_oauth_state_binding_"
    KEY_PREFIX = LEGACY_KEY_PREFIX

    def __init__(self, backend: SQLiteOAuthStateStore):
        self.backend = backend

    @classmethod
    def _session_binding(cls):
        for key in tuple(session):
            if isinstance(key, str) and key.startswith(cls.LEGACY_KEY_PREFIX):
                session.pop(key, None)
        binding_id = session.get(cls.SESSION_BINDING_KEY)
        if not isinstance(binding_id, str) or not 32 <= len(binding_id) <= 512:
            binding_id = secrets.token_urlsafe(32)
            session[cls.SESSION_BINDING_KEY] = binding_id
        return binding_id

    def store(self, state, nonce) -> None:
        self.backend.store(state, nonce, self._session_binding())

    def consume(self, state):
        result = self.consume_diagnostic(state)
        return result.nonce if result.consumed else None

    def consume_diagnostic(self, state):
        if not isinstance(state, str) or not 32 <= len(state) <= 512:
            return OAuthStateConsumeResult(False, reason="invalid_state_format")
        binding_id = session.get(self.SESSION_BINDING_KEY)
        if not isinstance(binding_id, str) or not 32 <= len(binding_id) <= 512:
            return OAuthStateConsumeResult(False, reason="session_binding_missing")
        return self.backend.consume_diagnostic(state, binding_id)

    def discard(self, state) -> bool:
        if not isinstance(state, str) or not 32 <= len(state) <= 512:
            return False
        binding_id = session.get(self.SESSION_BINDING_KEY)
        if not isinstance(binding_id, str) or not 32 <= len(binding_id) <= 512:
            return False
        return self.backend.discard(state, binding_id)
