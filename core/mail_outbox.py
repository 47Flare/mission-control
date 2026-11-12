"""Explicit encrypted Core mail outbox primitives.

This store never starts a worker or opens a transport. A trusted host must
validate sender/recipient authorization before enqueue and again immediately
before dispatch. SMTP acceptance is recorded as ``accepted``, not delivery.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import parseaddr
import json
import re
import secrets
import sqlite3
from pathlib import Path
from types import MappingProxyType
from collections.abc import Mapping
from typing import Protocol
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_ID = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_EMAIL = re.compile(r"[^\s@<>]+@[^\s@<>]+\Z")
_MESSAGE_ID = re.compile(r"<[^<>\r\n\x00]{1,900}>\Z")
_ERROR = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_MAX_PAYLOAD = 1_000_000


class CoreMailOutboxError(RuntimeError):
    """Safe outbox error with no payload or credential contents."""


class OutboxKeyProvider(Protocol):
    def active_key(self) -> tuple[str, bytes]: ...
    def key(self, key_id: str) -> bytes | None: ...


class CoreMailRecipientPolicy(Protocol):
    """Host-owned policy resolving current recipient/resource authorization."""

    def allows(self, *, sender: str, recipient: str, producer: str,
               authorization_ref: str | None) -> bool: ...


@dataclass(frozen=True)
class CoreMailEnvelope:
    sender: str
    recipient: str
    subject: str
    text: str
    html: str | None = None
    message_id: str | None = None
    in_reply_to: str | None = None
    references: tuple[str, ...] = ()
    authorization_ref: str | None = None

    def __post_init__(self):
        for label, address in (("sender", self.sender), ("recipient", self.recipient)):
            display, parsed = parseaddr(address) if isinstance(address, str) else (None, "")
            if (display or parsed != address or _EMAIL.fullmatch(address) is None
                    or len(address) > 254):
                raise ValueError(f"mail_{label}_invalid")
        if (not isinstance(self.subject, str) or not self.subject or len(self.subject) > 240
                or any(ord(ch) < 32 for ch in self.subject)):
            raise ValueError("mail_subject_invalid")
        for value, label, maximum in ((self.text, "text", _MAX_PAYLOAD),
                                      (self.html, "html", _MAX_PAYLOAD)):
            if value is None and label == "html":
                continue
            if (not isinstance(value, str) or not value or len(value.encode("utf-8")) > maximum
                    or "\x00" in value):
                raise ValueError(f"mail_{label}_invalid")
        for label, value in (("message_id", self.message_id),
                             ("in_reply_to", self.in_reply_to)):
            if value is not None and (not isinstance(value, str)
                    or _MESSAGE_ID.fullmatch(value) is None):
                raise ValueError(f"mail_{label}_invalid")
        if (not isinstance(self.references, tuple) or len(self.references) > 50
                or any(not isinstance(item, str) or _MESSAGE_ID.fullmatch(item) is None
                       for item in self.references)):
            raise ValueError("mail_references_invalid")
        if (self.authorization_ref is not None
                and (not isinstance(self.authorization_ref, str)
                     or not self.authorization_ref or len(self.authorization_ref) > 200
                     or any(ord(ch) < 32 for ch in self.authorization_ref))):
            raise ValueError("mail_authorization_ref_invalid")

    def canonical_bytes(self) -> bytes:
        payload = {
            "sender": self.sender, "recipient": self.recipient,
            "subject": self.subject, "text": self.text, "html": self.html,
            "message_id": self.message_id, "in_reply_to": self.in_reply_to,
            "references": list(self.references), "authorization_ref": self.authorization_ref,
        }
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        if len(encoded) > _MAX_PAYLOAD:
            raise ValueError("mail_payload_too_large")
        return encoded

    @classmethod
    def from_bytes(cls, value: bytes) -> "CoreMailEnvelope":
        try:
            data = json.loads(value.decode("utf-8"))
            if set(data) != {"sender", "recipient", "subject", "text", "html",
                             "message_id", "in_reply_to", "references", "authorization_ref"}:
                raise ValueError
            return cls(data["sender"], data["recipient"], data["subject"], data["text"],
                       data["html"], data["message_id"], data["in_reply_to"],
                       tuple(data["references"]), data["authorization_ref"])
        except Exception as exc:
            raise CoreMailOutboxError("mail_payload_unavailable") from exc

    def to_email_message(self, *, message_id: str) -> EmailMessage:
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = self.recipient
        message["Subject"] = self.subject
        message["Message-ID"] = self.message_id or message_id
        if self.in_reply_to:
            message["In-Reply-To"] = self.in_reply_to
        if self.references:
            message["References"] = " ".join(self.references)
        message.set_content(self.text)
        if self.html is not None:
            message.add_alternative(self.html, subtype="html")
        return message


@dataclass(frozen=True)
class MailOutboxReceipt:
    outbox_id: str
    state: str
    duplicate: bool


@dataclass(frozen=True)
class MailOutboxClaim:
    outbox_id: str
    claim_token: str = field(repr=False)
    worker_ref: str
    attempt: int
    envelope: CoreMailEnvelope


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class CoreMailOutboxStore:
    """Low-level store; authorization and transport are supplied by Core host."""

    schema_version = 1

    def __init__(self, database: str | Path, key_provider: OutboxKeyProvider):
        if (not callable(getattr(key_provider, "active_key", None))
                or not callable(getattr(key_provider, "key", None))):
            raise ValueError("an explicit mail outbox key provider is required")
        path = Path(database).expanduser()
        if not path.is_absolute() or path.is_symlink():
            raise ValueError("mail outbox database must be an absolute non-symlink path")
        self.database = path.resolve(strict=False)
        self.key_provider = key_provider

    def _connect(self):
        if self.database.is_symlink() or not self.database.is_file():
            raise CoreMailOutboxError("mail_outbox_database_unavailable")
        db = sqlite3.connect(str(self.database), timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def initialize_schema(self):
        """Explicit additive initialization; application startup never calls it."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_outbox_schema (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL)""")
            row = db.execute("SELECT version FROM core_mail_outbox_schema WHERE singleton=1").fetchone()
            if row is not None and row["version"] != self.schema_version:
                raise CoreMailOutboxError("mail_outbox_schema_unsupported")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_outbox (
                outbox_id TEXT PRIMARY KEY, producer TEXT NOT NULL,
                idempotency_key TEXT NOT NULL, key_id TEXT NOT NULL,
                nonce BLOB NOT NULL, ciphertext BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','claimed','accepted','failed','uncertain')),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                claim_token TEXT, worker_ref TEXT, lease_expires_at TEXT,
                accepted_at TEXT, error_code TEXT,
                UNIQUE(producer,idempotency_key))""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_outbox_attempts (
                attempt_id TEXT PRIMARY KEY, outbox_id TEXT NOT NULL
                  REFERENCES core_mail_outbox(outbox_id) ON DELETE RESTRICT,
                attempt_no INTEGER NOT NULL, worker_ref TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('claimed','accepted','failed','uncertain')),
                started_at TEXT NOT NULL, finished_at TEXT, error_code TEXT,
                UNIQUE(outbox_id,attempt_no))""")
            db.execute("""CREATE TABLE IF NOT EXISTS core_mail_outbox_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT, outbox_id TEXT NOT NULL
                  REFERENCES core_mail_outbox(outbox_id) ON DELETE RESTRICT,
                occurred_at TEXT NOT NULL, producer TEXT NOT NULL,
                event TEXT NOT NULL CHECK(event IN ('queued','claimed','accepted','failed','uncertain','claim_expired')),
                error_code TEXT)""")
            db.execute("CREATE INDEX IF NOT EXISTS core_mail_outbox_pending_idx "
                       "ON core_mail_outbox(state,created_at,outbox_id)")
            if row is None:
                db.execute("INSERT INTO core_mail_outbox_schema(singleton,version) VALUES(1,?)",
                           (self.schema_version,))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _verify_schema(self, db):
        try:
            row = db.execute("SELECT version FROM core_mail_outbox_schema WHERE singleton=1").fetchone()
        except sqlite3.Error as exc:
            raise CoreMailOutboxError("mail_outbox_schema_unavailable") from exc
        if row is None or row["version"] != self.schema_version:
            raise CoreMailOutboxError("mail_outbox_schema_unsupported")

    def verify_schema(self):
        """Read-only schema and SQLite integrity verification."""
        db = self._connect()
        try:
            self._verify_schema(db)
            integrity = db.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise CoreMailOutboxError("mail_outbox_integrity_failed")
            if db.execute("PRAGMA foreign_key_check").fetchall():
                raise CoreMailOutboxError("mail_outbox_foreign_key_check_failed")
        finally:
            db.close()

    @staticmethod
    def _text(value, label, maximum=128):
        if (not isinstance(value, str) or not value or len(value) > maximum
                or any(ord(ch) < 32 for ch in value)):
            raise ValueError(f"mail_{label}_invalid")
        return value

    def _encrypt(self, outbox_id, producer, idempotency_key, payload):
        try:
            key_id, key = self.key_provider.active_key()
            if not isinstance(key_id, str) or not key_id or len(key_id) > 32 or len(key) != 32:
                raise ValueError
            nonce = secrets.token_bytes(12)
            aad = "\0".join((outbox_id, producer, idempotency_key)).encode("utf-8")
            ciphertext = AESGCM(key).encrypt(nonce, payload, aad)
            return key_id, nonce, ciphertext
        except Exception as exc:
            raise CoreMailOutboxError("mail_outbox_encryption_unavailable") from exc

    def _decrypt(self, row):
        try:
            key = self.key_provider.key(row["key_id"])
            if not isinstance(key, bytes) or len(key) != 32:
                raise ValueError
            aad = "\0".join((row["outbox_id"], row["producer"],
                              row["idempotency_key"])).encode("utf-8")
            clear = AESGCM(key).decrypt(row["nonce"], row["ciphertext"], aad)
            return CoreMailEnvelope.from_bytes(clear)
        except CoreMailOutboxError:
            raise
        except Exception as exc:
            raise CoreMailOutboxError("mail_payload_unavailable") from exc

    def enqueue(self, envelope: CoreMailEnvelope, *, producer: str,
                idempotency_key: str) -> MailOutboxReceipt:
        if not isinstance(envelope, CoreMailEnvelope):
            raise TypeError("a validated CoreMailEnvelope is required")
        producer = self._text(producer, "producer", 64)
        if _ID.fullmatch(producer) is None:
            raise ValueError("mail_producer_invalid")
        idempotency_key = self._text(idempotency_key, "idempotency_key", 200)
        payload = envelope.canonical_bytes()
        outbox_id = "cm_" + uuid4().hex
        key_id, nonce, ciphertext = self._encrypt(outbox_id, producer, idempotency_key, payload)
        now = _now()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._verify_schema(db)
            existing = db.execute("SELECT * FROM core_mail_outbox WHERE producer=? AND idempotency_key=?",
                                  (producer, idempotency_key)).fetchone()
            if existing:
                old = self._decrypt(existing)
                if old.canonical_bytes() != payload:
                    raise CoreMailOutboxError("mail_idempotency_conflict")
                db.commit()
                return MailOutboxReceipt(existing["outbox_id"], existing["state"], True)
            db.execute("""INSERT INTO core_mail_outbox
                (outbox_id,producer,idempotency_key,key_id,nonce,ciphertext,state,
                 attempts,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'pending',0,?,?)""",
                (outbox_id, producer, idempotency_key, key_id, nonce, ciphertext, now, now))
            db.execute("INSERT INTO core_mail_outbox_audit(outbox_id,occurred_at,producer,event) "
                       "VALUES(?,?,?,'queued')", (outbox_id, now, producer))
            db.commit()
            return MailOutboxReceipt(outbox_id, "pending", False)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def claim(self, outbox_id: str, *, worker_ref: str, lease_seconds=120):
        self._text(outbox_id, "outbox_id", 80)
        worker_ref = self._text(worker_ref, "worker", 100)
        if type(lease_seconds) is not int or not 10 <= lease_seconds <= 900:
            raise ValueError("mail_lease_invalid")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._verify_schema(db)
            row = db.execute("SELECT * FROM core_mail_outbox WHERE outbox_id=?",
                             (outbox_id,)).fetchone()
            if row is None or row["state"] != "pending":
                db.commit()
                return None
            envelope = self._decrypt(row)
            token = secrets.token_urlsafe(32)
            now = datetime.now(timezone.utc)
            expires = (now + timedelta(seconds=lease_seconds)).isoformat(timespec="milliseconds")
            now_text = now.isoformat(timespec="milliseconds")
            attempt = row["attempts"] + 1
            changed = db.execute("""UPDATE core_mail_outbox SET state='claimed',attempts=?,
                claim_token=?,worker_ref=?,lease_expires_at=?,updated_at=?
                WHERE outbox_id=? AND state='pending'""",
                (attempt, token, worker_ref, expires, now_text, outbox_id)).rowcount
            if changed != 1:
                db.rollback()
                return None
            db.execute("""INSERT INTO core_mail_outbox_attempts
                (attempt_id,outbox_id,attempt_no,worker_ref,state,started_at)
                VALUES(?,?,?,?, 'claimed',?)""",
                (uuid4().hex, outbox_id, attempt, worker_ref, now_text))
            db.execute("INSERT INTO core_mail_outbox_audit(outbox_id,occurred_at,producer,event) "
                       "VALUES(?,?,?,'claimed')", (outbox_id, now_text, row["producer"]))
            db.commit()
            return MailOutboxClaim(outbox_id, token, worker_ref, attempt, envelope)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def claim_next(self, *, worker_ref: str, lease_seconds=120):
        db = self._connect()
        try:
            self._verify_schema(db)
            row = db.execute("SELECT outbox_id FROM core_mail_outbox WHERE state='pending' "
                             "ORDER BY created_at,outbox_id LIMIT 1").fetchone()
        finally:
            db.close()
        return (self.claim(row["outbox_id"], worker_ref=worker_ref,
                           lease_seconds=lease_seconds) if row else None)

    def complete(self, claim: MailOutboxClaim, *, result: str, error_code=None):
        if not isinstance(claim, MailOutboxClaim):
            raise TypeError("a Core mail outbox claim is required")
        if result not in {"accepted", "failed", "uncertain"}:
            raise ValueError("mail_result_invalid")
        if error_code is not None and (not isinstance(error_code, str)
                or _ERROR.fullmatch(error_code) is None):
            raise ValueError("mail_error_code_invalid")
        db = self._connect()
        now = _now()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._verify_schema(db)
            row = db.execute("SELECT producer FROM core_mail_outbox WHERE outbox_id=? AND state='claimed' "
                             "AND claim_token=? AND worker_ref=?",
                             (claim.outbox_id, claim.claim_token, claim.worker_ref)).fetchone()
            if row is None:
                db.rollback()
                return False
            changed = db.execute("""UPDATE core_mail_outbox SET state=?,updated_at=?,
                accepted_at=CASE WHEN ?='accepted' THEN ? ELSE NULL END,
                error_code=?,claim_token=NULL,worker_ref=NULL,lease_expires_at=NULL
                WHERE outbox_id=? AND state='claimed' AND claim_token=?""",
                (result, now, result, now, error_code, claim.outbox_id,
                 claim.claim_token)).rowcount
            if changed != 1:
                db.rollback()
                return False
            db.execute("""UPDATE core_mail_outbox_attempts SET state=?,finished_at=?,error_code=?
                WHERE outbox_id=? AND attempt_no=? AND state='claimed'""",
                (result, now, error_code, claim.outbox_id, claim.attempt))
            db.execute("INSERT INTO core_mail_outbox_audit(outbox_id,occurred_at,producer,event,error_code) "
                       "VALUES(?,?,?,?,?)", (claim.outbox_id, now, row["producer"], result, error_code))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def expire_claims(self):
        """Turn expired in-flight attempts into uncertain; never makes them pending."""
        db = self._connect()
        now = _now()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._verify_schema(db)
            expired = db.execute("SELECT outbox_id,producer,attempts FROM core_mail_outbox "
                                 "WHERE state='claimed' AND lease_expires_at<=?", (now,)).fetchall()
            for row in expired:
                db.execute("""UPDATE core_mail_outbox SET state='uncertain',updated_at=?,
                    error_code='claim_lease_expired',claim_token=NULL,worker_ref=NULL,
                    lease_expires_at=NULL WHERE outbox_id=? AND state='claimed'""",
                    (now, row["outbox_id"]))
                db.execute("""UPDATE core_mail_outbox_attempts SET state='uncertain',
                    finished_at=?,error_code='claim_lease_expired'
                    WHERE outbox_id=? AND attempt_no=? AND state='claimed'""",
                    (now, row["outbox_id"], row["attempts"]))
                db.execute("INSERT INTO core_mail_outbox_audit(outbox_id,occurred_at,producer,event,error_code) "
                           "VALUES(?,?,?,'claim_expired','claim_lease_expired')",
                           (row["outbox_id"], now, row["producer"]))
            db.commit()
            return len(expired)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def metadata(self, outbox_id: str):
        db = self._connect()
        try:
            self._verify_schema(db)
            row = db.execute("""SELECT outbox_id,producer,state,attempts,created_at,
                updated_at,accepted_at,error_code FROM core_mail_outbox WHERE outbox_id=?""",
                (outbox_id,)).fetchone()
            return dict(row) if row else None
        finally:
            db.close()

    def attempts(self, outbox_id: str):
        db = self._connect()
        try:
            self._verify_schema(db)
            rows = db.execute("""SELECT attempt_no,worker_ref,state,started_at,
                finished_at,error_code FROM core_mail_outbox_attempts
                WHERE outbox_id=? ORDER BY attempt_no""", (outbox_id,)).fetchall()
            return [dict(row) for row in rows]
        finally:
            db.close()

    def audit(self, outbox_id: str):
        db = self._connect()
        try:
            self._verify_schema(db)
            rows = db.execute("""SELECT occurred_at,producer,event,error_code
                FROM core_mail_outbox_audit WHERE outbox_id=? ORDER BY id""",
                (outbox_id,)).fetchall()
            return [dict(row) for row in rows]
        finally:
            db.close()


@dataclass(frozen=True)
class MailDispatchResult:
    state: str
    error_code: str | None = None


class CoreMailService:
    """Host-owned mail facade; plugins receive only its producer-scoped port.

    Enqueue is durable and never submits. ``dispatch_once`` is an explicit
    host call; it requires current sender and recipient policy decisions before
    invoking the injected Core transport. It never retries uncertain results.
    """

    def __init__(self, outbox: CoreMailOutboxStore, *, sender_policy,
                 recipient_policy: CoreMailRecipientPolicy, transport,
                 dispatch_enabled: bool = False):
        if not isinstance(outbox, CoreMailOutboxStore):
            raise TypeError("Core mail outbox store is required")
        if not callable(getattr(sender_policy, "allows", None)):
            raise TypeError("host-owned sender policy is required")
        if not callable(getattr(recipient_policy, "allows", None)):
            raise TypeError("host-owned recipient policy is required")
        if not callable(getattr(transport, "submit", None)):
            raise TypeError("Core mail transport is required")
        if type(dispatch_enabled) is not bool:
            raise TypeError("mail dispatch gate must be an explicit boolean")
        self._outbox = outbox
        self._sender_policy = sender_policy
        self._recipient_policy = recipient_policy
        self._transport = transport
        self._dispatch_enabled = dispatch_enabled

    def scoped(self, producer: str):
        producer = CoreMailOutboxStore._text(producer, "producer", 64)
        if _ID.fullmatch(producer) is None:
            raise ValueError("mail_producer_invalid")
        return _ScopedCoreMailPort(self, producer)

    def scoped_plugin_ports(self, bindings: Mapping[str, str]):
        """Build immutable Core ``plugin_ports`` for explicit host bindings.

        Keys must match the capability keys allowlisted by trusted
        ``PluginSource`` objects. Values are producer identities chosen by the
        host. The Plugin Manager still applies each source's allowlist, and the
        returned objects expose enqueue only; dispatch remains host-only.
        """
        if not isinstance(bindings, Mapping) or not bindings:
            raise ValueError("mail_plugin_bindings_invalid")
        ports = {}
        producers = set()
        for capability, producer in bindings.items():
            if (not isinstance(capability, str) or _ID.fullmatch(capability) is None
                    or capability in ports):
                raise ValueError("mail_plugin_capability_invalid")
            port = self.scoped(producer)
            if producer in producers:
                raise ValueError("mail_plugin_producer_duplicated")
            producers.add(producer)
            ports[capability] = port
        return MappingProxyType(ports)

    def _recipient_allowed(self, envelope, producer):
        return self._authorization_error(envelope, producer) is None

    def _authorization_error(self, envelope, producer):
        try:
            if self._sender_policy.allows(envelope.sender) is not True:
                return "mail_sender_not_authorized"
            if self._recipient_policy.allows(
                    sender=envelope.sender, recipient=envelope.recipient,
                    producer=producer,
                    authorization_ref=envelope.authorization_ref) is not True:
                return "mail_recipient_not_authorized"
        except Exception as exc:
            raise CoreMailOutboxError("mail_policy_unavailable") from exc
        return None

    def _enqueue(self, envelope, producer, idempotency_key):
        if not isinstance(envelope, CoreMailEnvelope):
            raise TypeError("a validated CoreMailEnvelope is required")
        error_code = self._authorization_error(envelope, producer)
        if error_code is not None:
            raise CoreMailOutboxError(error_code)
        return self._outbox.enqueue(envelope, producer=producer,
                                    idempotency_key=idempotency_key)

    def dispatch_once(self, outbox_id: str, *, worker_ref: str, lease_seconds=120):
        """Explicitly claim and submit one message; no background work is started."""
        if not self._dispatch_enabled:
            return MailDispatchResult("unavailable", "mail_dispatch_disabled")
        claim = self._outbox.claim(outbox_id, worker_ref=worker_ref,
                                   lease_seconds=lease_seconds)
        if claim is None:
            return None
        metadata = self._outbox.metadata(outbox_id)
        producer = metadata["producer"] if metadata else "core.mail"
        try:
            error_code = self._authorization_error(claim.envelope, producer)
            transport_sender = getattr(getattr(self._transport, "config", None),
                                       "sender_email", None)
            if error_code is not None:
                self._outbox.complete(claim, result="failed",
                                      error_code=error_code.removeprefix("mail_"))
                return MailDispatchResult("failed", error_code)
            if (transport_sender is None
                    or transport_sender.casefold() != claim.envelope.sender.casefold()):
                self._outbox.complete(claim, result="failed", error_code="sender_not_authorized")
                return MailDispatchResult("failed", "sender_not_authorized")
            transport_sender_policy = getattr(self._transport, "sender_policy", None)
            if (transport_sender_policy is None
                    or transport_sender_policy.allows(claim.envelope.sender) is not True):
                self._outbox.complete(claim, result="failed", error_code="sender_not_authorized")
                return MailDispatchResult("failed", "sender_not_authorized")
        except Exception:
            self._outbox.complete(claim, result="failed",
                                  error_code="mail_policy_unavailable")
            return MailDispatchResult("failed", "mail_policy_unavailable")

        if not getattr(self._transport, "configured", False):
            self._outbox.complete(claim, result="failed", error_code="smtp_not_configured")
            return MailDispatchResult("failed", "smtp_not_configured")
        domain = claim.envelope.sender.rsplit("@", 1)[1]
        stable_id = claim.envelope.message_id or (
            f"<{claim.outbox_id.replace('_', '-') }@{domain}>")
        try:
            message = claim.envelope.to_email_message(message_id=stable_id)
            submission = self._transport.submit(message)
            state = getattr(submission, "state", "uncertain")
            error_code = getattr(submission, "error_code", None)
            outcome = {"sent": "accepted", "accepted": "accepted",
                       "failed": "failed", "uncertain": "uncertain",
                       "unavailable": "failed"}.get(state, "uncertain")
            if error_code is not None and _ERROR.fullmatch(error_code) is None:
                error_code = "smtp_result_invalid"
        except Exception:
            outcome, error_code = "uncertain", "smtp_result_uncertain"
        if not self._outbox.complete(claim, result=outcome, error_code=error_code):
            return MailDispatchResult("uncertain", "outbox_claim_lost")
        return MailDispatchResult(outcome, error_code)


class _ScopedCoreMailPort:
    """Narrow plugin port; producer identity is fixed by the Core host."""

    def __init__(self, service: CoreMailService, producer: str):
        self._service = service
        self._producer = producer

    def enqueue(self, envelope: CoreMailEnvelope, *, idempotency_key: str):
        return self._service._enqueue(envelope, self._producer, idempotency_key)
