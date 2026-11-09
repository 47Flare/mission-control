"""Atomic OAuth state storage for isolated laboratory tests only."""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import sqlite3
from contextlib import closing
from hmac import compare_digest
from datetime import datetime, timezone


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
        # Validate the stored value after consuming the record; malformed rows
        # cannot be replayed even if laboratory data was manually corrupted.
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
