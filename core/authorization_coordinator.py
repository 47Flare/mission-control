"""Durable serialization point for assistant-action authorization claims.

This module is a coordination mechanism, not an authorization store. Existing
Core providers remain the source of every authorization decision. Participating
SQLite writers acquire the coordinator lock before opening their own immediate
write transaction; a claim validates those providers while holding the same
lock, then durably records its immutable command binding before dispatch.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Callable


class AuthorizationCoordinatorError(RuntimeError):
    pass


class AuthorizationClaimConflict(AuthorizationCoordinatorError):
    pass


class AuthorizationClaimUnavailable(AuthorizationCoordinatorError):
    pass


class AuthorizationClaim:
    __slots__ = ("command_id", "request_ref", "binding_digest", "state", "created_at",
                 "outcome_digest", "created", "authorization_generation")

    def __init__(self, command_id, request_ref, binding_digest, state, created_at,
                 outcome_digest=None, *, created=False, authorization_generation=0):
        self.command_id = command_id
        self.request_ref = request_ref
        self.binding_digest = binding_digest
        self.state = state
        self.created_at = created_at
        self.outcome_digest = outcome_digest
        self.created = created is True
        self.authorization_generation = authorization_generation


class CoreAuthorizationCoordinator:
    """SQLite serialization and command claims shared by Core auth writers."""

    def __init__(self, path: str | Path, *, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        if not self.path.is_absolute() or self.path.is_symlink():
            raise ValueError("authorization_coordinator_path_invalid")
        self.clock = clock
        self._local = threading.local()
        self.initialize()

    def _connect(self):
        if self.path.is_symlink() or not self.path.exists():
            raise AuthorizationCoordinatorError("authorization_coordinator_unavailable")
        db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def initialize(self):
        if not self.path.parent.is_dir() or self.path.is_symlink():
            raise AuthorizationCoordinatorError("authorization_coordinator_unavailable")
        old_umask = os.umask(0o077)
        try:
            db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        finally:
            os.umask(old_umask)
        try:
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS authorization_generation ("
                       "singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                       "generation INTEGER NOT NULL CHECK(generation>=0))")
            db.execute("INSERT OR IGNORE INTO authorization_generation VALUES(1,0)")
            db.execute("""CREATE TABLE IF NOT EXISTS authorization_claims (
                command_id TEXT PRIMARY KEY,
                request_ref TEXT UNIQUE,
                binding_digest TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN
                    ('claimed','dispatched','completed','uncertain')),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                outcome_digest TEXT,
                authorization_generation INTEGER NOT NULL DEFAULT 0
            )""")
            claim_columns = {row[1] for row in db.execute(
                "PRAGMA table_info(authorization_claims)")}
            if "request_ref" not in claim_columns:
                legacy_claims = db.execute(
                    "SELECT COUNT(*) FROM authorization_claims").fetchone()[0]
                if legacy_claims:
                    raise AuthorizationCoordinatorError(
                        "legacy_authorization_claims_require_reconciliation")
                db.execute("ALTER TABLE authorization_claims ADD COLUMN request_ref TEXT")
                db.execute("CREATE UNIQUE INDEX IF NOT EXISTS authorization_claims_request_ref "
                           "ON authorization_claims(request_ref)")
            if "authorization_generation" not in claim_columns:
                db.execute("ALTER TABLE authorization_claims ADD COLUMN "
                           "authorization_generation INTEGER NOT NULL DEFAULT 0")
            db.execute("CREATE INDEX IF NOT EXISTS authorization_claims_state "
                       "ON authorization_claims(state,updated_at)")
            db.execute("PRAGMA user_version=1")
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    @staticmethod
    def binding_digest(binding) -> str:
        try:
            encoded = json.dumps(binding, ensure_ascii=False, sort_keys=True,
                                 separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ValueError("authorization_claim_binding_invalid") from exc
        return hashlib.sha256(encoded).hexdigest()

    def _state(self):
        return getattr(self._local, "state", None)

    @contextmanager
    def _transaction(self, *, mode: str):
        state = self._state()
        if state is not None:
            if mode == "claim" or state["mode"] == "claim" and mode != "writer":
                raise AuthorizationClaimUnavailable("authorization_coordinator_nested_claim")
            state["depth"] += 1
            try:
                yield state["db"]
            finally:
                state["depth"] -= 1
            return
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            state = {"db": db, "depth": 1, "mode": mode, "dirty": False}
            self._local.state = state
            yield db
            if state["dirty"]:
                db.execute("UPDATE authorization_generation SET generation=generation+1 "
                           "WHERE singleton=1")
            db.execute("COMMIT")
        except Exception:
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            self._local.state = None
            db.close()

    def _writer_begin(self):
        state = self._state()
        if state is None:
            manager = self._transaction(mode="writer")
            manager.__enter__()
            state = self._state()
            state["writer_context"] = manager
        else:
            if state["mode"] not in {"writer", "claim"}:
                raise AuthorizationCoordinatorError("authorization_coordinator_state_invalid")
        state["active_writers"] = state.get("active_writers", 0) + 1
        state["successful_writers"] = state.get("successful_writers", 0)
        state["dirty"] = True

    def _writer_end(self, success: bool):
        state = self._state()
        if (state is None or type(state.get("active_writers")) is not int
                or state["active_writers"] <= 0):
            raise AuthorizationCoordinatorError("authorization_coordinator_state_invalid")
        if success:
            state["successful_writers"] += 1
        state["active_writers"] -= 1
        if state["active_writers"]:
            return
        manager = state.get("writer_context")
        if manager is None:
            # A writer nested in a claim shares its root transaction; the
            # claim owns releasing that coordinator lock.
            return
        state.pop("writer_context", None)
        if state["successful_writers"]:
            manager.__exit__(None, None, None)
        else:
            try:
                manager.__exit__(RuntimeError,
                                 RuntimeError("source_transaction_rolled_back"), None)
            except RuntimeError:
                pass

    def claim(self, request_ref: str, binding, validate: Callable[[], bool]) -> AuthorizationClaim:
        if (not isinstance(request_ref, str) or not request_ref or len(request_ref) > 256
                or not callable(validate)):
            raise ValueError("authorization_claim_binding_invalid")
        digest = self.binding_digest(binding)
        state = self._state()
        if state is not None:
            raise AuthorizationClaimUnavailable("authorization_claim_requires_root_lock")
        now = int(self.clock())
        with self._transaction(mode="claim") as db:
            try:
                allowed = validate()
            except Exception:
                allowed = False
            if allowed is not True:
                raise AuthorizationClaimUnavailable("authorization_claim_denied")
            row = db.execute("SELECT command_id,request_ref,binding_digest,state,created_at,outcome_digest,"
                "authorization_generation "
                             "FROM authorization_claims WHERE request_ref=?",
                             (request_ref,)).fetchone()
            if row is not None:
                if row["binding_digest"] != digest:
                    raise AuthorizationClaimConflict("authorization_claim_conflict")
                return AuthorizationClaim(row["command_id"], row["request_ref"], row["binding_digest"],
                    row["state"], row["created_at"], row["outcome_digest"],
                    authorization_generation=row["authorization_generation"])
            command_id = secrets.token_urlsafe(32)
            generation = db.execute(
                "SELECT generation FROM authorization_generation WHERE singleton=1"
            ).fetchone()[0]
            if self._state()["dirty"]:
                generation += 1
            db.execute("INSERT INTO authorization_claims(command_id,request_ref,binding_digest,state,"
                       "created_at,updated_at,authorization_generation) "
                       "VALUES(?,?,?,'claimed',?,?,?)",
                       (command_id, request_ref, digest, now, now, generation))
            return AuthorizationClaim(command_id, request_ref, digest, "claimed", now, created=True,
                                      authorization_generation=generation)

    def _transition(self, command_id: str, binding_digest: str, *, state: str,
                    outcome_digest: str | None = None):
        if state not in {"dispatched", "completed", "uncertain"}:
            raise ValueError("authorization_claim_state_invalid")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT binding_digest,state FROM authorization_claims "
                             "WHERE command_id=?", (command_id,)).fetchone()
            if row is None or row["binding_digest"] != binding_digest:
                raise AuthorizationClaimUnavailable("authorization_claim_missing")
            allowed = {"claimed": {"dispatched", "uncertain"},
                       "dispatched": {"completed", "uncertain"},
                       "uncertain": {"uncertain", "completed"},
                       "completed": {"completed"}}
            if row["state"] == "completed" and state == "completed" \
                    and row["outcome_digest"] not in (None, outcome_digest):
                raise AuthorizationClaimConflict("authorization_claim_outcome_conflict")
            if state not in allowed.get(row["state"], set()):
                raise AuthorizationClaimUnavailable("authorization_claim_transition_invalid")
            db.execute("UPDATE authorization_claims SET state=?,updated_at=?,outcome_digest=? "
                       "WHERE command_id=? AND binding_digest=?",
                       (state, int(self.clock()), outcome_digest, command_id, binding_digest))
            db.execute("COMMIT")
            return True
        except Exception:
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            db.close()

    def mark_dispatched(self, command_id: str, binding_digest: str):
        return self._transition(command_id, binding_digest, state="dispatched")

    def mark_completed(self, command_id: str, binding_digest: str, outcome_digest: str):
        if not isinstance(outcome_digest, str) or len(outcome_digest) != 64:
            raise ValueError("authorization_claim_outcome_invalid")
        return self._transition(command_id, binding_digest, state="completed", outcome_digest=outcome_digest)

    def mark_uncertain(self, command_id: str, binding_digest: str):
        return self._transition(command_id, binding_digest, state="uncertain")

    def claim_state(self, command_id: str):
        db = self._connect()
        try:
            row = db.execute("SELECT command_id,request_ref,binding_digest,state,created_at,outcome_digest,"
                             "authorization_generation "
                             "FROM authorization_claims WHERE command_id=?",
                             (command_id,)).fetchone()
            if row is None:
                return None
            return AuthorizationClaim(row["command_id"], row["request_ref"], row["binding_digest"],
                row["state"], row["created_at"], row["outcome_digest"],
                authorization_generation=row["authorization_generation"])
        finally:
            db.close()

    def claim_for_request(self, request_ref: str):
        """Resolve a confirmation-ledger reference to its private command claim."""
        if not isinstance(request_ref, str) or not request_ref or len(request_ref) > 256:
            raise ValueError("authorization_claim_binding_invalid")
        db = self._connect()
        try:
            row = db.execute("SELECT command_id,request_ref,binding_digest,state,created_at,"
                             "outcome_digest,authorization_generation "
                             "FROM authorization_claims WHERE request_ref=?",
                             (request_ref,)).fetchone()
            if row is None:
                return None
            return AuthorizationClaim(row["command_id"], row["request_ref"],
                row["binding_digest"], row["state"], row["created_at"],
                row["outcome_digest"],
                authorization_generation=row["authorization_generation"])
        finally:
            db.close()


def coordinated_sqlite_connect(database, *, coordinator: CoreAuthorizationCoordinator,
                               timeout=5, isolation_level=None):
    """Open a source-store connection whose IMMEDIATE writer transaction joins Core lock."""
    if not isinstance(coordinator, CoreAuthorizationCoordinator):
        raise TypeError("authorization_coordinator_required")

    class _Connection(sqlite3.Connection):
        def execute(self, sql, parameters=(), /):
            command = sql.strip().rstrip(";").upper() if isinstance(sql, str) else ""
            if command == "BEGIN IMMEDIATE":
                coordinator._writer_begin()
                try:
                    result = super().execute(sql, parameters)
                    self._coordinator_active = True
                    return result
                except Exception:
                    coordinator._writer_end(False)
                    raise
            if command in {"COMMIT", "END"} and getattr(self, "_coordinator_active", False):
                result = super().execute(sql, parameters)
                self._coordinator_active = False
                coordinator._writer_end(True)
                return result
            if command == "ROLLBACK" and getattr(self, "_coordinator_active", False):
                try:
                    return super().execute(sql, parameters)
                finally:
                    self._coordinator_active = False
                    coordinator._writer_end(False)
            return super().execute(sql, parameters)

        def commit(self):
            active = getattr(self, "_coordinator_active", False)
            result = super().commit()
            if active:
                self._coordinator_active = False
                coordinator._writer_end(True)
            return result

        def rollback(self):
            active = getattr(self, "_coordinator_active", False)
            try:
                return super().rollback()
            finally:
                if active:
                    self._coordinator_active = False
                    coordinator._writer_end(False)

        def close(self):
            active = getattr(self, "_coordinator_active", False)
            try:
                return super().close()
            finally:
                if active:
                    self._coordinator_active = False
                    coordinator._writer_end(False)

    return sqlite3.connect(str(database), timeout=timeout,
                           isolation_level=isolation_level, factory=_Connection)
