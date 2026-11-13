"""Idempotent journal for superadmin initiated Stalwart mailbox mutations."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from maily.core_adapter import core
from maily.domain import EMAIL, MAX_QUOTA
from maily.errors import EmailProviderError


class OperationConflict(EmailProviderError):
    """A key was reused with different intent or another operation is pending."""


class OperationUncertain(EmailProviderError):
    """The request may have applied; reconcile with the same key before retrying."""


_KEY = re.compile(r"^[0-9a-f]{32}$")
_ACTIONS = {"quota", "suspend", "reactivate", "alias_add", "alias_remove", "delete"}


def initialise():
    with core.repository.transaction() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS maily_remote_operations (
            id TEXT PRIMARY KEY,
            actor TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            action TEXT NOT NULL,
            domain TEXT NOT NULL,
            address TEXT NOT NULL COLLATE NOCASE,
            remote_id TEXT NOT NULL,
            desired TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(actor,idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS maily_remote_operations_resource
            ON maily_remote_operations(remote_id,state);
        CREATE TABLE IF NOT EXISTS maily_remote_operation_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES maily_remote_operations(id),
            state TEXT NOT NULL,
            at TEXT NOT NULL
        );
        """)


def _now():
    return datetime.now(timezone.utc).isoformat()


def _desired(action, value):
    if action == "quota":
        if type(value) is not int or value <= 0 or value > MAX_QUOTA:
            raise ValueError("invalid quota")
        return str(value)
    if action in ("suspend", "reactivate"):
        return "suspended" if action == "suspend" else "active"
    if action in ("alias_add", "alias_remove"):
        if not isinstance(value, str) or "@" not in value:
            raise ValueError("invalid alias")
        return value.casefold()
    if action == "delete":
        return "deleted"
    raise ValueError("unsupported action")


def _matches(provider, row):
    """Observe exact identity and compare desired state; never issue a write."""
    identity = provider.read_individual_identity(row["address"])
    if row["action"] == "delete":
        return identity is None or (isinstance(identity, dict) and identity.get("id") != row["remote_id"])
    if not isinstance(identity, dict) or identity.get("id") != row["remote_id"]:
        return False
    action, desired = row["action"], row["desired"]
    if action == "quota":
        return identity.get("quota") == int(desired)
    if action in ("suspend", "reactivate"):
        return provider.account_suspension_matches(row["remote_id"], desired == "suspended")
    if action == "alias_add":
        return desired in {item.casefold() for item in identity.get("emails", [])}
    if action == "alias_remove":
        return desired not in {item.casefold() for item in identity.get("emails", [])}
    return False


def _apply(provider, row, value):
    action, address, remote_id = row["action"], row["address"], row["remote_id"]
    if action == "quota":
        return provider.set_quota(address, remote_id, value)
    if action in ("suspend", "reactivate"):
        return provider.set_account_suspended(address, remote_id, action == "suspend")
    if action in ("alias_add", "alias_remove"):
        return provider.change_alias(address, remote_id, value, action == "alias_add")
    if action == "delete":
        return provider.delete_account(address, remote_id, address)
    raise ValueError("unsupported action")


def _transition(operation_id, state):
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT state FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone()
        if not row:
            raise OperationConflict("operation_missing")
        if row["state"] == "confirmed":
            return
        db.execute("UPDATE maily_remote_operations SET state=?,updated_at=? WHERE id=?",
                   (state, _now(), operation_id))
        db.execute("INSERT INTO maily_remote_operation_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id, state, _now()))


def _reconcile(provider, row):
    try:
        matched = _matches(provider, row)
    except EmailProviderError:
        matched = False
    except Exception:
        matched = False
    state = "confirmed" if matched else "uncertain"
    _transition(row["id"], state)
    if state != "confirmed":
        raise OperationUncertain("operation_uncertain")
    return {"id": row["id"], "state": state, "reconciled": True}


def execute(provider, actor, key, action, domain, address, remote_id, value):
    """Journal intent, apply once, then confirm or reconcile on key replay."""
    if not isinstance(actor, str) or not actor or len(actor) > 256:
        raise OperationConflict("actor_missing")
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    if action not in _ACTIONS or not isinstance(domain, str) or not isinstance(address, str):
        raise ValueError("invalid operation")
    if not EMAIL.fullmatch(address):
        raise ValueError("invalid address")
    if not isinstance(remote_id, str) or not 1 <= len(remote_id) <= 256 or any(ord(c) < 32 for c in remote_id):
        raise ValueError("invalid remote id")
    desired = _desired(action, value)
    address = address.casefold()
    if address.rsplit("@", 1)[-1] != domain.casefold():
        raise ValueError("domain mismatch")
    if action == "delete" and (not isinstance(value, str) or value.casefold() != address):
        raise ValueError("deletion confirmation mismatch")
    if action in ("alias_add", "alias_remove") and value.casefold().rsplit("@", 1)[-1] != domain.casefold():
        raise ValueError("alias domain mismatch")
    fingerprint = (action, domain.casefold(), address, remote_id, desired)
    replay = False
    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT * FROM maily_remote_operations WHERE actor=? AND idempotency_key=?",
                           (actor, key)).fetchone()
        if prior:
            replay = True
            observed = (prior["action"], prior["domain"].casefold(), prior["address"].casefold(),
                        prior["remote_id"], prior["desired"])
            if observed != fingerprint:
                raise OperationConflict("idempotency_conflict")
            row = dict(prior)
        else:
            if db.execute("""SELECT 1 FROM maily_remote_operations
                            WHERE remote_id=? AND state IN ('pending','uncertain') LIMIT 1""",
                          (remote_id,)).fetchone():
                raise OperationConflict("operation_pending")
            operation_id = uuid.uuid4().hex
            now = _now()
            db.execute("""INSERT INTO maily_remote_operations
                (id,actor,idempotency_key,action,domain,address,remote_id,desired,state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?, 'pending',?,?)""",
                       (operation_id, actor, key, action, domain.casefold(), address, remote_id, desired, now, now))
            db.execute("INSERT INTO maily_remote_operation_events(operation_id,state,at) VALUES(?,?,?)",
                       (operation_id, "pending", now))
            row = dict(db.execute("SELECT * FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone())

    if row["state"] == "confirmed":
        return {"id": row["id"], "state": "confirmed", "replayed": True}
    if replay and row["state"] in ("pending", "uncertain"):
        return _reconcile(provider, row)
    if row["state"] == "failed":
        raise OperationConflict("operation_failed")

    try:
        result = _apply(provider, row, value)
        if isinstance(result, dict) and result.get("state") == "confirmed":
            _transition(row["id"], "confirmed")
            return {"id": row["id"], "state": "confirmed"}
        return _reconcile(provider, row)
    except OperationUncertain:
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc, WriteUncertain):
            return _reconcile(provider, row)
        # Adapter preconditions and JMAP notUpdated are definitive rejections;
        # network ambiguity is represented separately by WriteUncertain.
        _transition(row["id"], "failed")
        raise OperationConflict("operation_rejected") from None
    except Exception:
        _transition(row["id"], "uncertain")
        raise OperationUncertain("operation_uncertain") from None


def execute_password_reset(provider, actor, key, domain, address, remote_id, password):
    """Send one credential reset without persisting the secret or replaying it."""
    if not isinstance(actor, str) or not actor or len(actor) > 256:
        raise OperationConflict("actor_missing")
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("invalid idempotency key")
    if not isinstance(domain, str) or not isinstance(address, str) or not EMAIL.fullmatch(address):
        raise ValueError("invalid address")
    if address.casefold().rsplit("@", 1)[-1] != domain.casefold():
        raise ValueError("domain mismatch")
    if not isinstance(remote_id, str) or not 1 <= len(remote_id) <= 256 or any(ord(c) < 32 for c in remote_id):
        raise ValueError("invalid remote id")
    if not isinstance(password, str) or not 12 <= len(password) <= 1024:
        raise ValueError("invalid credential")

    with core.repository.transaction() as db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT * FROM maily_remote_operations WHERE actor=? AND idempotency_key=?",
                           (actor, key)).fetchone()
        if prior:
            fingerprint = (prior["action"], prior["domain"].casefold(), prior["address"].casefold(),
                           prior["remote_id"], prior["desired"])
            expected = ("password_reset", domain.casefold(), address.casefold(), remote_id, "credential_reset")
            if fingerprint != expected:
                raise OperationConflict("idempotency_conflict")
            # Passwords are intentionally uncomparable after the request. The
            # same key is status-only and never replays the supplied secret.
            if prior["state"] in ("pending", "uncertain"):
                raise OperationUncertain("credential_reset_uncertain")
            raise OperationConflict("credential_reset_key_used")
        if db.execute("""SELECT 1 FROM maily_remote_operations WHERE remote_id=?
                        AND action!='password_reset' AND state IN ('pending','uncertain') LIMIT 1""",
                      (remote_id,)).fetchone():
            raise OperationConflict("operation_pending")
        operation_id = uuid.uuid4().hex
        created = _now()
        db.execute("""INSERT INTO maily_remote_operations
            (id,actor,idempotency_key,action,domain,address,remote_id,desired,state,created_at,updated_at)
            VALUES(?,?,?,'password_reset',?,?,?,'credential_reset','pending',?,?)""",
                   (operation_id, actor, key, domain.casefold(), address.casefold(), remote_id, created, created))
        db.execute("INSERT INTO maily_remote_operation_events(operation_id,state,at) VALUES(?,?,?)",
                   (operation_id, "pending", created))
        row = dict(db.execute("SELECT * FROM maily_remote_operations WHERE id=?", (operation_id,)).fetchone())

    try:
        identity = provider.read_individual_identity(address)
        if not isinstance(identity, dict) or identity.get("id") != remote_id:
            _transition(operation_id, "failed")
            raise OperationConflict("identity_unconfirmed")
        result = provider.set_account_password_jmap(remote_id, password)
        if not isinstance(result, dict) or result.get("state") not in ("confirmed", "accepted_unverified"):
            _transition(operation_id, "uncertain")
            raise OperationUncertain("credential_reset_uncertain")
        _transition(operation_id, "confirmed")
        return {"id": operation_id, "state": "accepted_unverified"}
    except (OperationConflict, OperationUncertain):
        raise
    except EmailProviderError as exc:
        from maily.adapters.stalwart_write import WriteUncertain
        if isinstance(exc, WriteUncertain):
            _transition(operation_id, "uncertain")
            raise OperationUncertain("credential_reset_uncertain") from None
        _transition(operation_id, "failed")
        raise OperationConflict("credential_reset_rejected") from None
    except Exception:
        _transition(operation_id, "uncertain")
        raise OperationUncertain("credential_reset_uncertain") from None
