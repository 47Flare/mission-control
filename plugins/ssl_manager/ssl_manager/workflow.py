"""Deterministic operation state machine and idempotent local queue primitives.

This module is storage-agnostic. The SQLite implementation is a local reference
provider for tests and lab use only; it is not wired into the Atlas host.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Iterable

from .models import OperationalState


class OperationKind(StrEnum):
    DISCOVER = "discover"
    DIAGNOSE = "diagnose"
    ISSUE = "issue"
    RENEW = "renew"
    VERIFY = "verify"


class OperationStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    RETRY = "retry"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


_TRANSITIONS: dict[OperationStatus, frozenset[OperationStatus]] = {
    OperationStatus.QUEUED: frozenset({OperationStatus.RUNNING, OperationStatus.CANCELLED}),
    OperationStatus.RUNNING: frozenset({OperationStatus.RETRY, OperationStatus.SUCCEEDED, OperationStatus.FAILED}),
    OperationStatus.RETRY: frozenset({OperationStatus.RUNNING, OperationStatus.CANCELLED}),
    OperationStatus.SUCCEEDED: frozenset(),
    OperationStatus.FAILED: frozenset({OperationStatus.QUEUED}),
    OperationStatus.CANCELLED: frozenset(),
}


@dataclass(frozen=True, slots=True)
class Operation:
    operation_id: str
    idempotency_key: str
    lock_key: str
    kind: OperationKind
    names: tuple[str, ...]
    status: OperationStatus
    attempts: int
    next_attempt_at: datetime
    last_error_code: str | None = None


def certificate_set_key(names: Iterable[str]) -> str:
    from .adapters import _safe_name
    normalized = sorted({safe for name in names if (safe := _safe_name(name))})
    if not normalized:
        raise ValueError("at least one non-empty domain name is required")
    return hashlib.sha256("\0".join(normalized).encode("utf-8")).hexdigest()


class OperationQueue:
    """SQLite queue with unique idempotency and one active lock per domain set."""

    def __init__(self, connection: sqlite3.Connection, *, max_attempts: int = 6,
                 base_backoff_seconds: int = 30, max_backoff_seconds: int = 3600):
        if not 1 <= max_attempts <= 20:
            raise ValueError("max_attempts must be between 1 and 20")
        if not 1 <= base_backoff_seconds <= max_backoff_seconds <= 86400:
            raise ValueError("invalid backoff bounds")
        self.db = connection
        self.db.row_factory = sqlite3.Row
        self.max_attempts = max_attempts
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS ssl_operations (
                operation_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                lock_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                names_json TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                next_attempt_at TEXT NOT NULL,
                last_error_code TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ssl_operations_ready
                ON ssl_operations(status, next_attempt_at, created_at);
            CREATE UNIQUE INDEX IF NOT EXISTS ssl_operations_active_lock
                ON ssl_operations(lock_key)
                WHERE status IN ('queued', 'running', 'retry');
        """)

    def enqueue(self, *, kind: OperationKind, names: Iterable[str], idempotency_key: str,
                now: datetime | None = None) -> Operation:
        if not idempotency_key or len(idempotency_key) > 200:
            raise ValueError("invalid idempotency key")
        from .adapters import _safe_name
        canonical_names = tuple(sorted({safe for name in names if (safe := _safe_name(name))}))
        lock_key = certificate_set_key(canonical_names)
        moment = _utc(now or datetime.now(timezone.utc))
        existing = self.db.execute(
            "SELECT * FROM ssl_operations WHERE idempotency_key=?", (idempotency_key,)
        ).fetchone()
        if existing:
            return _row(existing)
        # A live operation for the same certificate set is returned, rather than
        # creating a duplicate regardless of which event delivery asked for it.
        active = self.db.execute(
            "SELECT * FROM ssl_operations WHERE lock_key=? AND status IN ('queued','running','retry')",
            (lock_key,),
        ).fetchone()
        if active:
            return _row(active)
        operation_id = hashlib.sha256(
            f"{idempotency_key}\0{moment.isoformat()}".encode("utf-8")
        ).hexdigest()[:32]
        self.db.execute(
            "INSERT INTO ssl_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            (operation_id, idempotency_key, lock_key, kind.value,
             json.dumps(canonical_names), OperationStatus.QUEUED.value, 0,
             moment.isoformat(), moment.isoformat(), moment.isoformat()),
        )
        self.db.commit()
        row = self.db.execute("SELECT * FROM ssl_operations WHERE operation_id=?", (operation_id,)).fetchone()
        return _row(row)

    def claim(self, *, now: datetime | None = None) -> Operation | None:
        moment = _utc(now or datetime.now(timezone.utc))
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT * FROM ssl_operations WHERE status IN ('queued','retry') AND next_attempt_at<=? "
                "ORDER BY next_attempt_at,created_at LIMIT 1", (moment.isoformat(),)
            ).fetchone()
            if row is None:
                return None
            attempts = row["attempts"] + 1
            self.db.execute(
                "UPDATE ssl_operations SET status=?, attempts=?, updated_at=? WHERE operation_id=?",
                (OperationStatus.RUNNING.value, attempts, moment.isoformat(), row["operation_id"]),
            )
            claimed = self.db.execute("SELECT * FROM ssl_operations WHERE operation_id=?", (row["operation_id"],)).fetchone()
            return _row(claimed)

    def finish(self, operation_id: str, *, success: bool, error_code: str | None = None,
               retryable: bool = False, now: datetime | None = None) -> Operation:
        with self.db:
            row = self.db.execute("SELECT * FROM ssl_operations WHERE operation_id=?", (operation_id,)).fetchone()
            if row is None:
                raise KeyError("unknown operation")
            current = OperationStatus(row["status"])
            if current is not OperationStatus.RUNNING:
                raise ValueError("only a running operation can finish")
            moment = _utc(now or datetime.now(timezone.utc))
            if success:
                target = OperationStatus.SUCCEEDED
                next_attempt = moment
                safe_error = None
            elif retryable and row["attempts"] < self.max_attempts:
                target = OperationStatus.RETRY
                exponent = max(0, row["attempts"] - 1)
                delay = min(self.base_backoff_seconds * (2 ** exponent), self.max_backoff_seconds)
                next_attempt = moment + timedelta(seconds=delay)
                safe_error = _safe_error_code(error_code)
            else:
                target = OperationStatus.FAILED
                next_attempt = moment
                safe_error = _safe_error_code(error_code)
            self._transition(current, target)
            self.db.execute(
                "UPDATE ssl_operations SET status=?,next_attempt_at=?,last_error_code=?,updated_at=? WHERE operation_id=?",
                (target.value, next_attempt.isoformat(), safe_error, moment.isoformat(), operation_id),
            )
            result = self.db.execute("SELECT * FROM ssl_operations WHERE operation_id=?", (operation_id,)).fetchone()
            return _row(result)

    def recover_stale(self, *, older_than: datetime, now: datetime | None = None) -> int:
        """Requeue stale claims after a worker restart without duplicating operations."""
        moment = _utc(now or datetime.now(timezone.utc))
        threshold = _utc(older_than)
        if threshold > moment:
            raise ValueError("older_than cannot be in the future")
        with self.db:
            cursor = self.db.execute(
                "UPDATE ssl_operations SET status=?,next_attempt_at=?,updated_at=? "
                "WHERE status=? AND updated_at<=? AND attempts<?",
                (OperationStatus.RETRY.value, moment.isoformat(), moment.isoformat(),
                 OperationStatus.RUNNING.value, threshold.isoformat(), self.max_attempts),
            )
            return cursor.rowcount

    def _transition(self, source: OperationStatus, target: OperationStatus) -> None:
        if target not in _TRANSITIONS[source]:
            raise ValueError(f"invalid operation transition: {source.value}->{target.value}")


def transition_certificate_state(current: OperationalState, target: OperationalState) -> OperationalState:
    allowed = {
        OperationalState.AWAITING_HOSTING: {OperationalState.AWAITING_DIAGNOSIS, OperationalState.MONITORING_SUSPENDED},
        OperationalState.AWAITING_DIAGNOSIS: {OperationalState.AWAITING_DNS, OperationalState.AWAITING_VALIDATION,
                                               OperationalState.ACTIVE, OperationalState.INVALID,
                                               OperationalState.MANAGER_UNKNOWN, OperationalState.MANAGEMENT_CONFLICT,
                                               OperationalState.MONITORING_SUSPENDED},
        OperationalState.AWAITING_DNS: {OperationalState.AWAITING_DIAGNOSIS, OperationalState.AWAITING_VALIDATION,
                                         OperationalState.ISSUANCE_FAILED, OperationalState.MONITORING_SUSPENDED},
        OperationalState.AWAITING_VALIDATION: {OperationalState.ISSUING, OperationalState.ACTIVE,
                                               OperationalState.ISSUANCE_FAILED, OperationalState.MONITORING_SUSPENDED},
        OperationalState.ISSUING: {OperationalState.ACTIVE, OperationalState.ISSUANCE_FAILED,
                                    OperationalState.NOT_APPLIED, OperationalState.MONITORING_SUSPENDED},
        OperationalState.ACTIVE: {OperationalState.RENEWAL_DUE, OperationalState.RENEWING,
                                  OperationalState.EXPIRED, OperationalState.INVALID,
                                  OperationalState.NOT_APPLIED, OperationalState.MONITORING_SUSPENDED},
        OperationalState.RENEWAL_DUE: {OperationalState.RENEWING, OperationalState.ACTIVE,
                                        OperationalState.RENEWAL_FAILED, OperationalState.EXPIRED,
                                        OperationalState.MONITORING_SUSPENDED},
        OperationalState.RENEWING: {OperationalState.ACTIVE, OperationalState.RENEWAL_FAILED,
                                    OperationalState.EXPIRED, OperationalState.NOT_APPLIED,
                                    OperationalState.MONITORING_SUSPENDED},
        OperationalState.ISSUANCE_FAILED: {OperationalState.AWAITING_DIAGNOSIS, OperationalState.AWAITING_DNS,
                                           OperationalState.AWAITING_VALIDATION,
                                           OperationalState.MONITORING_SUSPENDED},
        OperationalState.RENEWAL_FAILED: {OperationalState.RENEWING, OperationalState.ACTIVE,
                                          OperationalState.EXPIRED, OperationalState.MONITORING_SUSPENDED},
        OperationalState.EXPIRED: {OperationalState.RENEWING, OperationalState.ACTIVE, OperationalState.INVALID,
                                   OperationalState.MONITORING_SUSPENDED},
        OperationalState.INVALID: {OperationalState.AWAITING_DIAGNOSIS, OperationalState.AWAITING_VALIDATION,
                                   OperationalState.ISSUING, OperationalState.ACTIVE,
                                   OperationalState.MONITORING_SUSPENDED},
        OperationalState.NOT_APPLIED: {OperationalState.ACTIVE, OperationalState.ISSUING,
                                       OperationalState.RENEWING, OperationalState.MONITORING_SUSPENDED},
        OperationalState.MANAGER_UNKNOWN: {OperationalState.AWAITING_DIAGNOSIS, OperationalState.MONITORING_SUSPENDED},
        OperationalState.MANAGEMENT_CONFLICT: {OperationalState.AWAITING_DIAGNOSIS, OperationalState.MONITORING_SUSPENDED},
        OperationalState.MONITORING_SUSPENDED: {OperationalState.AWAITING_HOSTING, OperationalState.AWAITING_DIAGNOSIS,
                                                OperationalState.ACTIVE, OperationalState.RENEWAL_DUE,
                                                OperationalState.EXPIRED},
    }
    if target not in allowed[current]:
        raise ValueError(f"invalid certificate state transition: {current.value}->{target.value}")
    return target


def reconcile_observations(*, public_state: OperationalState | None,
                           origin_state: OperationalState | None,
                           manager: str | None,
                           has_active_hosting: bool,
                           has_authorized_server: bool) -> OperationalState:
    """Combine independent public/origin observations without collapsing CDN state."""
    if not has_active_hosting:
        return OperationalState.AWAITING_HOSTING
    if not has_authorized_server:
        return OperationalState.MANAGER_UNKNOWN if manager is None else OperationalState.AWAITING_DIAGNOSIS
    if not manager:
        return OperationalState.MANAGER_UNKNOWN
    if public_state is None and origin_state is None:
        return OperationalState.AWAITING_DIAGNOSIS
    # A valid CDN certificate cannot make an invalid/missing origin look active.
    if origin_state in {OperationalState.EXPIRED, OperationalState.INVALID,
                        OperationalState.NOT_APPLIED, OperationalState.RENEWAL_FAILED}:
        return origin_state
    if origin_state is None:
        return OperationalState.AWAITING_DIAGNOSIS
    if public_state in {OperationalState.EXPIRED, OperationalState.INVALID,
                        OperationalState.NOT_APPLIED}:
        return public_state
    if origin_state is OperationalState.ACTIVE and public_state is OperationalState.ACTIVE:
        return OperationalState.ACTIVE
    return origin_state


def _safe_error_code(value: str | None) -> str | None:
    if value is None:
        return None
    if not value or len(value) > 80 or not all(ch.isupper() or ch.isdigit() or ch in "_.-" for ch in value):
        raise ValueError("error_code must be a stable uppercase code")
    return value


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _row(row: sqlite3.Row | tuple) -> Operation:
    names_json = row["names_json"] if isinstance(row, sqlite3.Row) else row[4]
    return Operation(
        operation_id=row["operation_id"], idempotency_key=row["idempotency_key"],
        lock_key=row["lock_key"], kind=OperationKind(row["kind"]),
        names=tuple(json.loads(names_json)), status=OperationStatus(row["status"]),
        attempts=row["attempts"], next_attempt_at=datetime.fromisoformat(row["next_attempt_at"]),
        last_error_code=row["last_error_code"],
    )
