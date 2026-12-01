"""Durable confirmation and idempotency ledger for host-mediated plugin actions.

Only keyed digests and bounded operation metadata are persisted. Business
parameters and results remain with the plugin handler; uncertain side effects
are never replayed automatically.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
from typing import Callable
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .assistant_actions import ConfirmationBinding, ConfirmationTicket


EXECUTION_LEASE_SECONDS = 300


class ActionLedgerError(RuntimeError):
    pass


class IdempotencyConflict(ActionLedgerError):
    """An idempotency key was reused with a different action or payload."""


class ActionAlreadyRunning(ActionLedgerError):
    pass


class ActionOutcomeUncertain(ActionLedgerError):
    """A prior side effect may have completed; automatic retry is unsafe."""

    def __init__(self, message: str, *, transitioned: bool = False):
        super().__init__(message)
        self.transitioned = transitioned


class ActionPreviouslyFailed(ActionLedgerError):
    pass


@dataclass(frozen=True)
class ActionClaim:
    operation_id: str
    replayed: bool = False
    state: str = "executing"
    result_digest: str | None = None


@dataclass(frozen=True)
class ActionReceipt:
    operation_id: str
    state: str
    result_digest: str | None


class SQLiteActionStateStore:
    """SQLite-backed one-shot confirmations and durable idempotency records.

    The database is expected to be in the private Core data directory. The
    caller supplies the dedicated stable v1 ledger key, separate from session
    and rate-limit keys.
    Invocation tombstones are retained indefinitely so an old key cannot become
    executable again after a cleanup window.
    """

    def __init__(self, path: str | Path, *, key: bytes,
                 clock: Callable[[], float] = time.time):
        self.path = Path(path)
        if not self.path.is_absolute() or self.path.is_symlink():
            raise ValueError("assistant_action_store_path_invalid")
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("assistant_action_store_key_invalid")
        self._key = key
        self._payload_cipher = AESGCM(hmac.new(
            key, b"assistant-action-payload-encryption\0", hashlib.sha256).digest())
        self._clock = clock

    def _mac(self, purpose: str, value: str) -> str:
        message = purpose.encode("ascii") + b"\0" + value.encode("utf-8", "strict")
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def select_oauth_account_context(self, *, family_id: str, client_id: str,
                                     actor_id: str, session_version: int,
                                     account_id: str, expires_at: int) -> bool:
        """Persist a human-selected account encrypted and bound to an OAuth family."""
        if (not all(isinstance(value, str) and value and len(value) <= 256
                    for value in (family_id, client_id, actor_id, account_id))
                or type(session_version) is not int or session_version < 0
                or type(expires_at) is not int or expires_at <= int(self._clock())
                or expires_at > int(self._clock()) + 30 * 24 * 60 * 60):
            return False
        family_hash = self._mac("oauth-family", family_id)
        client_hash = self._mac("oauth-client", client_id)
        actor_hash = self._mac("actor", actor_id)
        aad = f"v1:{family_hash}:{client_hash}:{actor_hash}:{session_version}".encode("ascii")
        nonce = os.urandom(12)
        ciphertext = self._payload_cipher.encrypt(
            nonce, account_id.encode("utf-8", "strict"), aad)
        now = int(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO assistant_action_account_contexts
                (family_hash,client_hash,actor_hash,session_version,key_version,
                 account_nonce,account_ciphertext,selected_at,expires_at)
                VALUES(?,?,?,?, 'v1',?,?,?,?)
                ON CONFLICT(family_hash,client_hash) DO UPDATE SET
                    actor_hash=excluded.actor_hash,session_version=excluded.session_version,
                    key_version=excluded.key_version,account_nonce=excluded.account_nonce,
                    account_ciphertext=excluded.account_ciphertext,
                    selected_at=excluded.selected_at,expires_at=excluded.expires_at""",
                (family_hash, client_hash, actor_hash, session_version, nonce,
                 ciphertext, now, expires_at))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def selected_oauth_account_context(self, *, family_id: str, client_id: str,
                                       actor_id: str, session_version: int) -> str | None:
        if (not all(isinstance(value, str) and value and len(value) <= 256
                    for value in (family_id, client_id, actor_id))
                or type(session_version) is not int or session_version < 0):
            return None
        family_hash = self._mac("oauth-family", family_id)
        client_hash = self._mac("oauth-client", client_id)
        actor_hash = self._mac("actor", actor_id)
        db = self._connect()
        try:
            row = db.execute("""SELECT actor_hash,session_version,key_version,
                account_nonce,account_ciphertext,expires_at
                FROM assistant_action_account_contexts
                WHERE family_hash=? AND client_hash=?""",
                (family_hash, client_hash)).fetchone()
            if (row is None or row["expires_at"] <= int(self._clock())
                    or row["session_version"] != session_version
                    or row["key_version"] != "v1"
                    or not hmac.compare_digest(row["actor_hash"], actor_hash)):
                return None
            aad = f"v1:{family_hash}:{client_hash}:{actor_hash}:{session_version}".encode("ascii")
            try:
                account_id = self._payload_cipher.decrypt(
                    row["account_nonce"], row["account_ciphertext"], aad).decode("utf-8", "strict")
            except Exception:
                raise ActionLedgerError("selected account context is unavailable") from None
            return account_id if account_id and len(account_id) <= 256 else None
        finally:
            db.close()

    def _connect(self):
        if not self.path.exists() or self.path.is_symlink():
            raise RuntimeError("assistant_action_store_unavailable")
        db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=5000")
        return db

    def initialize_schema(self) -> None:
        if not self.path.parent.is_dir() or self.path.is_symlink():
            raise RuntimeError("assistant_action_store_parent_invalid")
        old_umask = os.umask(0o077)
        try:
            db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        finally:
            os.umask(old_umask)
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS assistant_action_invocations(
                operation_id TEXT PRIMARY KEY,
                idempotency_hash TEXT NOT NULL UNIQUE,
                binding_hash TEXT NOT NULL,
                action_id TEXT NOT NULL,
                action_version TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN
                  ('awaiting_confirmation','executing','completed','failed','uncertain','expired')),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                approved_at INTEGER,
                approver_hash TEXT,
                actor_hash TEXT NOT NULL,
                session_version INTEGER,
                payload_nonce BLOB,
                payload_ciphertext BLOB,
                result_digest TEXT,
                error_code TEXT
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS assistant_action_invocation_state "
                       "ON assistant_action_invocations(state,updated_at)")
            db.execute("""CREATE TABLE IF NOT EXISTS assistant_action_account_contexts(
                family_hash TEXT NOT NULL,
                client_hash TEXT NOT NULL,
                actor_hash TEXT NOT NULL,
                session_version INTEGER NOT NULL,
                key_version TEXT NOT NULL CHECK(key_version='v1'),
                account_nonce BLOB NOT NULL,
                account_ciphertext BLOB NOT NULL,
                selected_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY(family_hash,client_hash)
            )""")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        if os.name != "nt":
            try:
                self.path.chmod(0o600)
            except OSError as exc:
                raise RuntimeError("assistant_action_store_permissions_invalid") from exc
            if stat.S_IMODE(self.path.stat().st_mode) & 0o077:
                raise RuntimeError("assistant_action_store_permissions_invalid")
            if stat.S_IMODE(self.path.parent.stat().st_mode) & 0o007:
                raise RuntimeError("assistant_action_store_directory_permissions_invalid")

    @staticmethod
    def _canonical(value) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False)

    def _hashes(self, binding: ConfirmationBinding) -> tuple[str, str]:
        idempotency = self._canonical({
            "actor": binding.actor_id,
            "client": getattr(binding, "client_id", None),
            "account": binding.account_id,
            "action": binding.action_id,
            "version": binding.action_version,
            "key": binding.idempotency_key,
        })
        exact_binding = self._canonical({
            "actor": binding.actor_id,
            "client": getattr(binding, "client_id", None),
            "session_version": getattr(binding, "session_version", None),
            "oauth_family_id": getattr(binding, "oauth_family_id", None),
            "oauth_scope_hash": getattr(binding, "oauth_scope_hash", None),
            "account": binding.account_id,
            "action": binding.action_id,
            "version": binding.action_version,
            "parameters_hash": binding.parameters_hash,
            "resource": binding.resource_id,
            "resource_revision": getattr(binding, "resource_revision", None),
            "idempotency_key": binding.idempotency_key,
        })
        return self._mac("idempotency", idempotency), self._mac("binding", exact_binding)

    def issue(self, binding: ConfirmationBinding, *, ttl_seconds: int,
              payload: dict | None = None) -> ConfirmationTicket:
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 900:
            raise ValueError("assistant_action_confirmation_ttl_invalid")
        key_hash, binding_hash = self._hashes(binding)
        if not isinstance(payload, dict):
            raise ValueError("assistant_action_confirmation_payload_required")
        try:
            payload_bytes = self._canonical(payload).encode("utf-8", "strict")
        except (TypeError, ValueError) as exc:
            raise ValueError("assistant_action_confirmation_payload_invalid") from exc
        if len(payload_bytes) > 16_384:
            raise ValueError("assistant_action_confirmation_payload_too_large")
        now = int(self._clock())
        expires = now + ttl_seconds
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT operation_id,binding_hash,state,expires_at,approved_at,"
                             "result_digest FROM "
                             "assistant_action_invocations WHERE idempotency_hash=?",
                             (key_hash,)).fetchone()
            if row is not None:
                if not hmac.compare_digest(row["binding_hash"], binding_hash):
                    raise IdempotencyConflict("idempotency key payload conflict")
                if row["state"] == "completed":
                    db.commit()
                    return ConfirmationTicket(None, float(now), row["operation_id"],
                        replayed=True, result_digest=row["result_digest"])
                if row["state"] != "awaiting_confirmation":
                    raise ActionLedgerError("idempotency key is already in use")
                if row["expires_at"] <= now or row["approved_at"] is not None:
                    raise ActionLedgerError("confirmation is expired or already approved")
                operation_id = row["operation_id"]
                expires = row["expires_at"]
            else:
                operation_id = uuid4().hex
                nonce = os.urandom(12)
                ciphertext = self._payload_cipher.encrypt(
                    nonce, payload_bytes, operation_id.encode("ascii"))
                db.execute("""INSERT INTO assistant_action_invocations
                    (operation_id,idempotency_hash,binding_hash,action_id,action_version,
                     state,created_at,updated_at,expires_at,actor_hash,session_version,
                     payload_nonce,payload_ciphertext)
                    VALUES(?,?,?,?,?,'awaiting_confirmation',?,?,?,?,?,?,?)""",
                    (operation_id, key_hash, binding_hash, binding.action_id,
                     binding.action_version, now, now, expires,
                     self._mac("actor", binding.actor_id), binding.session_version,
                     nonce, ciphertext))
            db.commit()
            # Approval is performed separately by a Core session+CSRF route;
            # there is deliberately no confirmation secret for the MCP model.
            return ConfirmationTicket(None, expires, operation_id)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def pending_for_approval(self, operation_id: str, *, actor_id: str,
                              session_version: int) -> dict | None:
        """Decrypt one pending action only for its original live session identity."""
        if (not re_full_operation_id(operation_id) or not isinstance(actor_id, str)
                or type(session_version) is not int):
            return None
        db = self._connect()
        try:
            row = db.execute("""SELECT action_id,action_version,state,expires_at,actor_hash,
                session_version,approved_at,payload_nonce,payload_ciphertext
                FROM assistant_action_invocations WHERE operation_id=?""",
                (operation_id,)).fetchone()
            if (row is None or row["state"] != "awaiting_confirmation"
                    or row["expires_at"] <= int(self._clock())
                    or row["approved_at"] is not None
                    or row["session_version"] != session_version
                    or not hmac.compare_digest(row["actor_hash"], self._mac("actor", actor_id))
                    or row["payload_nonce"] is None or row["payload_ciphertext"] is None):
                return None
            try:
                decoded = self._payload_cipher.decrypt(
                    row["payload_nonce"], row["payload_ciphertext"], operation_id.encode("ascii"))
                payload = json.loads(decoded.decode("utf-8", "strict"))
            except Exception:
                raise ActionLedgerError("confirmation payload is unavailable") from None
            if (not isinstance(payload, dict) or payload.get("action_id") != row["action_id"]
                    or payload.get("action_version") != row["action_version"]):
                raise ActionLedgerError("confirmation payload is invalid")
            return {"operation_id": operation_id, **payload}
        finally:
            db.close()

    def approved_pending_for_execution(self, operation_id: str, *, actor_id: str,
                                       session_version: int) -> dict | None:
        """Return the encrypted operation only to its actor after approval."""
        if (not re_full_operation_id(operation_id) or not isinstance(actor_id, str)
                or type(session_version) is not int):
            return None
        db = self._connect()
        try:
            row = db.execute("""SELECT action_id,action_version,state,expires_at,actor_hash,
                session_version,approved_at,payload_nonce,payload_ciphertext
                FROM assistant_action_invocations WHERE operation_id=?""",
                (operation_id,)).fetchone()
            if (row is None or row["state"] != "awaiting_confirmation"
                    or row["approved_at"] is None or row["expires_at"] <= int(self._clock())
                    or row["session_version"] != session_version
                    or not hmac.compare_digest(row["actor_hash"], self._mac("actor", actor_id))
                    or row["payload_nonce"] is None or row["payload_ciphertext"] is None):
                return None
            try:
                decoded = self._payload_cipher.decrypt(
                    row["payload_nonce"], row["payload_ciphertext"], operation_id.encode("ascii"))
                payload = json.loads(decoded.decode("utf-8", "strict"))
            except Exception:
                raise ActionLedgerError("approved operation payload is unavailable") from None
            if (not isinstance(payload, dict) or payload.get("action_id") != row["action_id"]
                    or payload.get("action_version") != row["action_version"]):
                raise ActionLedgerError("approved operation payload is invalid")
            return {"operation_id": operation_id, **payload}
        finally:
            db.close()

    def approve(self, operation_id: str, binding: ConfirmationBinding, *,
                approver_actor_id: str, approver_session_version: int) -> bool:
        """Record host-verified human approval; caller must enforce session and CSRF."""
        if (not re_full_operation_id(operation_id)
                or approver_actor_id != binding.actor_id
                or approver_session_version != binding.session_version):
            return False
        key_hash, binding_hash = self._hashes(binding)
        now = int(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT operation_id,binding_hash,state,expires_at,approved_at "
                "FROM assistant_action_invocations WHERE idempotency_hash=?", (key_hash,)).fetchone()
            if (row is None or row["operation_id"] != operation_id
                    or not hmac.compare_digest(row["binding_hash"], binding_hash)
                    or row["state"] != "awaiting_confirmation" or row["expires_at"] <= now
                    or row["approved_at"] is not None):
                db.rollback()
                return False
            changed = db.execute("""UPDATE assistant_action_invocations
                SET approved_at=?,approver_hash=?,updated_at=?
                WHERE operation_id=? AND state='awaiting_confirmation' AND approved_at IS NULL""",
                (now, self._mac("approver", approver_actor_id), now, operation_id)).rowcount
            if changed != 1:
                db.rollback()
                return False
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def invalidate_pending(self, operation_id: str, *, error_code: str) -> bool:
        """Make an unapproved ticket unusable and erase its encrypted payload."""
        if (not re_full_operation_id(operation_id) or not isinstance(error_code, str)
                or not error_code or len(error_code) > 80
                or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in error_code)):
            return False
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE assistant_action_invocations
                SET state='failed',updated_at=?,error_code=?,payload_nonce=NULL,
                    payload_ciphertext=NULL
                WHERE operation_id=? AND state='awaiting_confirmation'
                  AND approved_at IS NULL""",
                (int(self._clock()), error_code, operation_id)).rowcount
            db.commit()
            return changed == 1
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def approve_pending(self, operation_id: str, *, approver_actor_id: str,
                        approver_session_version: int) -> bool:
        """Host-route helper after its session, CSRF, and confirmation-page checks."""
        payload = self.pending_for_approval(operation_id, actor_id=approver_actor_id,
                                            session_version=approver_session_version)
        if payload is None:
            return False
        parameters = payload.get("parameters")
        if not isinstance(parameters, dict):
            return False
        try:
            canonical = self._canonical(parameters).encode("utf-8", "strict")
            scopes = payload.get("oauth_scopes")
            scope_hash = (hashlib.sha256(" ".join(sorted(scopes)).encode()).hexdigest()
                          if isinstance(scopes, list) else None)
            binding = ConfirmationBinding(
                actor_id=payload["actor_id"], account_id=payload.get("account_id"),
                action_id=payload["action_id"], action_version=payload["action_version"],
                parameters_hash=hashlib.sha256(canonical).hexdigest(),
                resource_id=payload.get("resource_id"),
                idempotency_key=payload["idempotency_key"],
                client_id=payload.get("client_id"),
                session_version=payload.get("session_version"),
                oauth_scope_hash=scope_hash,
                resource_revision=payload.get("resource_revision"),
                oauth_family_id=payload.get("family_id"))
        except (KeyError, TypeError, ValueError):
            return False
        return self.approve(operation_id, binding, approver_actor_id=approver_actor_id,
                            approver_session_version=approver_session_version)

    def claim(self, binding: ConfirmationBinding, *, confirmation_token: str | None,
              confirmation_required: bool) -> ActionClaim:
        key_hash, binding_hash = self._hashes(binding)
        now = int(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM assistant_action_invocations "
                             "WHERE idempotency_hash=?", (key_hash,)).fetchone()
            if row is None:
                if confirmation_required:
                    raise ActionLedgerError("confirmation required before invocation")
                operation_id = uuid4().hex
                db.execute("""INSERT INTO assistant_action_invocations
                    (operation_id,idempotency_hash,binding_hash,action_id,action_version,
                     state,created_at,updated_at,expires_at,actor_hash,session_version)
                    VALUES(?,?,?,?,?,'executing',?,?,?,?,?)""",
                    (operation_id, key_hash, binding_hash, binding.action_id,
                     binding.action_version, now, now, 0,
                     self._mac("actor", binding.actor_id), binding.session_version))
                db.commit()
                return ActionClaim(operation_id)
            if not hmac.compare_digest(row["binding_hash"], binding_hash):
                raise IdempotencyConflict("idempotency key payload conflict")
            state = row["state"]
            operation_id = row["operation_id"]
            if state == "awaiting_confirmation":
                if row["expires_at"] <= now:
                    db.execute("UPDATE assistant_action_invocations SET state='expired',updated_at=? "
                               "WHERE operation_id=? AND state='awaiting_confirmation'",
                               (now, operation_id))
                    db.commit()
                    raise ActionLedgerError("confirmation expired")
                if not confirmation_required or row["approved_at"] is None:
                    raise ActionLedgerError("human confirmation is required")
                db.execute("UPDATE assistant_action_invocations SET state='executing',updated_at=?, "
                           "payload_nonce=NULL,payload_ciphertext=NULL "
                           "WHERE operation_id=? AND state='awaiting_confirmation'",
                           (now, operation_id))
                db.commit()
                return ActionClaim(operation_id)
            if state == "completed":
                db.commit()
                return ActionClaim(operation_id, replayed=True, state=state,
                                   result_digest=row["result_digest"])
            if state == "executing":
                if row["updated_at"] <= now - EXECUTION_LEASE_SECONDS:
                    changed = db.execute("""UPDATE assistant_action_invocations
                        SET state='uncertain',updated_at=?,error_code='execution_lease_expired',
                            payload_nonce=NULL,payload_ciphertext=NULL
                        WHERE operation_id=? AND state='executing' AND updated_at<=?""",
                        (now, operation_id, now - EXECUTION_LEASE_SECONDS)).rowcount
                    db.commit()
                    raise ActionOutcomeUncertain(
                        "operation lease expired; outcome requires reconciliation",
                        transitioned=changed == 1)
                raise ActionAlreadyRunning("operation is already running")
            if state == "uncertain":
                raise ActionOutcomeUncertain("operation outcome requires reconciliation")
            if state in {"failed", "expired"}:
                raise ActionPreviouslyFailed("operation cannot be replayed")
            raise ActionLedgerError("operation state invalid")
        except Exception:
            if db.in_transaction:
                db.rollback()
            raise
        finally:
            db.close()

    def reconcile_stale_executions(self, *, lease_seconds: int = EXECUTION_LEASE_SECONDS) -> int:
        """Atomically quarantine expired execution leases; never requeue side effects.

        The host may call this during startup/maintenance. A concurrent caller
        also performs the single-operation transition in ``claim`` before it
        reports an expired execution as uncertain.
        """
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ValueError("assistant_action_execution_lease_invalid")
        now = int(self._clock())
        cutoff = now - lease_seconds
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE assistant_action_invocations
                SET state='uncertain',updated_at=?,error_code='execution_lease_expired',
                    payload_nonce=NULL,payload_ciphertext=NULL
                WHERE state='executing' AND updated_at<=?""",
                (now, cutoff)).rowcount
            db.commit()
            return changed
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def renew_execution_lease(self, operation_id: str) -> bool:
        """Extend a live execution lease while its handler is still running."""
        if not isinstance(operation_id, str) or not re_full_operation_id(operation_id):
            return False
        db = self._connect()
        try:
            changed = db.execute("""UPDATE assistant_action_invocations
                SET updated_at=? WHERE operation_id=? AND state='executing'""",
                (int(self._clock()), operation_id)).rowcount
            db.commit()
            return changed == 1
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def finish(self, operation_id: str, *, success: bool,
               result_digest: str | None = None, error_code: str | None = None,
               uncertain: bool = False) -> None:
        if not isinstance(operation_id, str) or not re_full_operation_id(operation_id):
            raise ValueError("assistant_action_operation_id_invalid")
        if result_digest is not None and (len(result_digest) != 64
                or any(c not in "0123456789abcdef" for c in result_digest)):
            raise ValueError("assistant_action_result_digest_invalid")
        if error_code is not None and (len(error_code) > 80
                or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in error_code)):
            raise ValueError("assistant_action_error_code_invalid")
        state = "completed" if success else ("uncertain" if uncertain else "failed")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("""UPDATE assistant_action_invocations
                SET state=?,updated_at=?,result_digest=?,error_code=?,
                    payload_nonce=CASE WHEN ?='uncertain' THEN payload_nonce ELSE NULL END,
                    payload_ciphertext=CASE WHEN ?='uncertain' THEN payload_ciphertext ELSE NULL END
                WHERE operation_id=? AND state='executing'""",
                (state, int(self._clock()), result_digest, error_code, state, state,
                 operation_id)).rowcount
            if changed != 1:
                raise ActionLedgerError("operation is not executing")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def cleanup_expired_confirmations(self) -> int:
        """Remove expired/consumed tickets while retaining idempotency tombstones."""
        now = int(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            expired = db.execute("UPDATE assistant_action_invocations SET state='expired',updated_at=? "
                ",payload_nonce=NULL,payload_ciphertext=NULL "
                "WHERE state='awaiting_confirmation' AND expires_at<=?", (now, now))
            db.commit()
            return expired.rowcount
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def receipt(self, binding: ConfirmationBinding) -> ActionReceipt | None:
        key_hash, binding_hash = self._hashes(binding)
        db = self._connect()
        try:
            row = db.execute("SELECT operation_id,binding_hash,state,result_digest "
                "FROM assistant_action_invocations WHERE idempotency_hash=?", (key_hash,)).fetchone()
            if row is None:
                return None
            if not hmac.compare_digest(row["binding_hash"], binding_hash):
                raise IdempotencyConflict("idempotency key payload conflict")
            return ActionReceipt(row["operation_id"], row["state"], row["result_digest"])
        finally:
            db.close()

    def digest_result(self, value) -> str:
        """Return a keyed digest without persisting or exposing the result body."""
        try:
            encoded = self._canonical(value).encode("utf-8", "strict")
        except (TypeError, ValueError) as exc:
            raise ValueError("assistant_action_result_invalid") from exc
        if len(encoded) > 65_536:
            raise ValueError("assistant_action_result_too_large")
        return hmac.new(self._key, b"assistant-action-result\0" + encoded,
                        hashlib.sha256).hexdigest()


def re_full_operation_id(value: str) -> bool:
    return len(value) == 32 and all(char in "0123456789abcdef" for char in value)
