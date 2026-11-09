"""Atomic OAuth state storage for isolated laboratory tests only."""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import sqlite3
from contextlib import closing
from hmac import compare_digest
from datetime import datetime, timezone
from dataclasses import dataclass
import secrets
from flask import session


class SQLiteLabOAuthStateStore:
    """Persist synthetic state server-side and consume it under a SQLite write lock.

    The store is never constructed by an application factory. Its database path
    must be inside an already-created synthetic lab directory. This is not an
    operational OAuth store or a substitute for a distributed production store.
    """

    def __init__(self, database_path, *, lab_root, clock=None, max_age_seconds=300):
        if type(max_age_seconds) is not int or not 30 <= max_age_seconds <= 900:
            raise ValueError("OAuth state lifetime must be between 30 and 900 seconds")
        root = Path(lab_root).resolve()
        if not root.is_dir():
            raise ValueError("laboratory root must already exist")
        candidate = Path(database_path)
        candidate = candidate if candidate.is_absolute() else root / candidate
        if candidate.is_symlink():
            raise ValueError("OAuth state database cannot be a symlink")
        path = candidate.resolve()
        if path == root or not path.is_relative_to(root) or not path.parent.is_dir():
            raise ValueError("OAuth state database must be inside lab_root")
        self.path = path
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self.max_age_seconds = max_age_seconds
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS core_lab_oauth_state (
                state_hash TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                issued_at REAL NOT NULL
            )""")

    @staticmethod
    def _state_hash(state):
        if not isinstance(state, str) or not 32 <= len(state) <= 512:
            raise ValueError("OAuth state must be a bounded random string")
        return sha256(state.encode("utf-8")).hexdigest()

    def store(self, state, nonce):
        state_hash = self._state_hash(state)
        if not isinstance(nonce, str) or not 32 <= len(nonce) <= 512:
            raise ValueError("OAuth nonce must be a bounded random string")
        now = self._now()
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("DELETE FROM core_lab_oauth_state WHERE issued_at < ?",
                           (now - self.max_age_seconds,))
                db.execute("INSERT INTO core_lab_oauth_state(state_hash,nonce,issued_at) "
                           "VALUES(?,?,?)", (state_hash, nonce, now))
                db.commit()
            except Exception:
                db.rollback()
                raise

    def consume(self, state):
        try:
            state_hash = self._state_hash(state)
        except ValueError:
            return None
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT nonce,issued_at FROM core_lab_oauth_state WHERE state_hash=?",
                    (state_hash,),
                ).fetchone()
                if row is not None:
                    db.execute("DELETE FROM core_lab_oauth_state WHERE state_hash=?",
                               (state_hash,))
                db.commit()
            except Exception:
                db.rollback()
                raise
        if row is None:
            return None
        nonce, issued_at = row
        now = self._now()
        if now < issued_at or now - issued_at >= self.max_age_seconds:
            return None
        if not isinstance(nonce, str) or not 32 <= len(nonce) <= 512:
            return None
        if not compare_digest(state_hash, sha256(state.encode("utf-8")).hexdigest()):
            return None
        return nonce

    def _now(self):
        now = self._clock()
        if type(now) not in (int, float):
            raise ValueError("OAuth state clock must return a timestamp")
        return now

    def discard(self, state):
        try:
            state_hash = self._state_hash(state)
        except ValueError:
            return False
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cursor = db.execute(
                    "DELETE FROM core_lab_oauth_state WHERE state_hash=?", (state_hash,))
                db.commit()
                return cursor.rowcount == 1
            except Exception:
                db.rollback()
                raise


@dataclass(frozen=True)
class OAuthStateConsumeResult:
    """Explicit laboratory result; technical store failures remain exceptions."""
    consumed: bool
    nonce: str | None = None


class SQLiteLabBoundOAuthStateStore:
    """Synthetic process-shared state store bound to an initiating transaction.

    This isolated G48 prototype deliberately does not implement the legacy
    ``OAuthStateStore`` contract and is not wired into application composition.
    """

    def __init__(self, database_path, *, lab_root, clock=None, max_age_seconds=300):
        if type(max_age_seconds) is not int or not 30 <= max_age_seconds <= 900:
            raise ValueError("OAuth state lifetime must be between 30 and 900 seconds")
        root = Path(lab_root).resolve()
        if not root.is_dir():
            raise ValueError("laboratory root must already exist")
        candidate = Path(database_path)
        candidate = candidate if candidate.is_absolute() else root / candidate
        if candidate.is_symlink():
            raise ValueError("OAuth state database cannot be a symlink")
        path = candidate.resolve()
        if path == root or not path.is_relative_to(root) or not path.parent.is_dir():
            raise ValueError("OAuth state database must be inside lab_root")
        self.path = path
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self.max_age_seconds = max_age_seconds
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS core_lab_oauth_state_g48 (
                state_hash TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                binding_hash TEXT NOT NULL,
                issued_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )""")

    @staticmethod
    def _hash(value, label):
        if not isinstance(value, str) or not 32 <= len(value) <= 512:
            raise ValueError(f"OAuth {label} must be a bounded random string")
        return sha256(value.encode("utf-8")).hexdigest()

    def _now(self):
        now = self._clock()
        if type(now) not in (int, float):
            raise ValueError("OAuth state clock must return a timestamp")
        return now

    def store(self, state, nonce, binding_id, *, expires_at=None):
        state_hash = self._hash(state, "state")
        binding_hash = self._hash(binding_id, "binding")
        if not isinstance(nonce, str) or not 32 <= len(nonce) <= 512:
            raise ValueError("OAuth nonce must be a bounded random string")
        now = self._now()
        expiry = now + self.max_age_seconds if expires_at is None else expires_at
        if (type(expiry) not in (int, float) or expiry <= now
                or expiry > now + self.max_age_seconds):
            raise ValueError("OAuth state expiry is invalid")
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("DELETE FROM core_lab_oauth_state_g48 WHERE expires_at <= ?", (now,))
                db.execute(
                    "INSERT INTO core_lab_oauth_state_g48 "
                    "(state_hash,nonce,binding_hash,issued_at,expires_at) VALUES(?,?,?,?,?)",
                    (state_hash, nonce, binding_hash, now, expiry),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise

    def consume(self, state, binding_id):
        try:
            state_hash = self._hash(state, "state")
            binding_hash = self._hash(binding_id, "binding")
        except ValueError:
            return OAuthStateConsumeResult(False)
        instant = self._now()
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT nonce,binding_hash,issued_at,expires_at "
                    "FROM core_lab_oauth_state_g48 WHERE state_hash=?", (state_hash,),
                ).fetchone()
                if row is None:
                    db.commit()
                    return OAuthStateConsumeResult(False)
                nonce, expected_binding, issued_at, expires_at = row
                if instant >= expires_at or instant < issued_at:
                    db.execute("DELETE FROM core_lab_oauth_state_g48 WHERE state_hash=?",
                               (state_hash,))
                    db.commit()
                    return OAuthStateConsumeResult(False)
                if not compare_digest(expected_binding, binding_hash):
                    db.commit()
                    return OAuthStateConsumeResult(False)
                db.execute("DELETE FROM core_lab_oauth_state_g48 WHERE state_hash=?",
                           (state_hash,))
                db.commit()
            except Exception:
                db.rollback()
                raise
        if not isinstance(nonce, str) or not 32 <= len(nonce) <= 512:
            return OAuthStateConsumeResult(False)
        return OAuthStateConsumeResult(True, nonce)

    def discard(self, state, binding_id):
        try:
            state_hash = self._hash(state, "state")
            binding_hash = self._hash(binding_id, "binding")
        except ValueError:
            return False
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cursor = db.execute(
                    "DELETE FROM core_lab_oauth_state_g48 "
                    "WHERE state_hash=? AND binding_hash=?", (state_hash, binding_hash),
                )
                db.commit()
                return cursor.rowcount == 1
            except Exception:
                db.rollback()
                raise


class FlaskSessionBoundOAuthStateStore:
    """Optional CoreOAuthFlow adapter bound to the initiating Flask session.

    Intended only for synthetic/laboratory composition until the public Core
    contract is reviewed. Session keys contain a state digest, never raw state.
    """

    KEY_PREFIX = "_core_oauth_g48_binding_"

    def __init__(self, store):
        self.store_backend = store

    @classmethod
    def _session_key(cls, state):
        digest = SQLiteLabBoundOAuthStateStore._hash(state, "state")
        return cls.KEY_PREFIX + digest

    def store(self, state, nonce):
        key = self._session_key(state)
        binding_id = secrets.token_urlsafe(32)
        session[key] = binding_id
        try:
            self.store_backend.store(state, nonce, binding_id)
        except Exception:
            session.pop(key, None)
            raise

    def consume(self, state):
        try:
            key = self._session_key(state)
        except ValueError:
            return None
        binding_id = session.get(key)
        if not isinstance(binding_id, str):
            return None
        try:
            result = self.store_backend.consume(state, binding_id)
            return result.nonce if result.consumed else None
        finally:
            session.pop(key, None)

    def discard(self, state):
        try:
            key = self._session_key(state)
        except ValueError:
            return False
        binding_id = session.pop(key, None)
        if not isinstance(binding_id, str):
            return False
        return self.store_backend.discard(state, binding_id)
