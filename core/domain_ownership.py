"""Core-owned administrative domain associations.

This store records the account relationship only. It does not prove legal title,
create DNS, email or hosting resources, or replace plugin-owned service data.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from uuid import uuid4

from .contracts import AuthorizationRequest, ClientContext


_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_ALLOWED_SERVICE_PROVIDERS = frozenset({"domain-watcher", "maily"})
_VERIFY_TTL = timedelta(hours=24)
_PLUGIN_DOMAIN_SERVICES = {
    "domain-watcher": ("domain-watcher:view", "domain-watcher.domains", "domain"),
    "maily": ("email:view", "maily.email", "maily.domain"),
}


def emit_domain_core_audit(audit, identity, event, result, *, account_id=None,
                           metadata=None, severity="info"):
    """Write a fixed, sanitized Core audit event to the existing sink."""
    if (not isinstance(event, str) or not event.startswith("domain.ownership_")
            or not isinstance(result, str)
            or result not in {"success", "allowed", "denied", "revoked", "created",
                              "updated", "failed", "pending", "recorded", "accepted",
                              "rejected", "expired", "unavailable"}
            or severity not in {"debug", "info", "warning", "error", "critical"}):
        return
    suffix = event.removeprefix("domain.ownership_")
    core_event = "domain_ownership." + suffix
    subject_id = getattr(identity, "subject_id", None)
    if not isinstance(subject_id, str) or not subject_id:
        return
    actor_ref = hashlib.sha256(subject_id.encode("utf-8", "replace")).hexdigest()
    account_ref = (hashlib.sha256(account_id.encode("utf-8", "replace")).hexdigest()[:24]
                   if isinstance(account_id, str) and account_id else None)
    safe_metadata = {"operation": suffix[:96]}
    if isinstance(metadata, dict):
        if (type(metadata.get("count")) is int and 0 <= metadata["count"] <= 2**31 - 1):
            safe_metadata["count"] = metadata["count"]
        service = metadata.get("service")
        if isinstance(service, str) and re.fullmatch(r"[a-z][a-z0-9:._-]{0,95}", service):
            safe_metadata["service"] = service
    correlation_id = None
    try:
        from flask import g, has_request_context
        candidate = getattr(g, "core_correlation_id", None) if has_request_context() else None
        if isinstance(candidate, str) and re.fullmatch(r"[a-f0-9]{32}", candidate):
            correlation_id = candidate
    except Exception:
        pass
    writer = getattr(audit, "emit_plugin_event", None)
    if callable(writer):
        writer(occurred_at=_stamp(), event=core_event, actor_ref=actor_ref,
               result=result, stream="audit", source_plugin=None,
               category="administration", severity=severity, account_ref=account_ref,
               correlation_id=correlation_id, reason_code=None,
               metadata_json=json.dumps(safe_metadata, separators=(",", ":"), sort_keys=True))
        return
    emit = getattr(audit, "emit", None)
    if callable(emit):
        emit(core_event, {"actor_hash": actor_ref, "result": result})


def _now():
    return datetime.now(timezone.utc)


def _stamp(value=None):
    return (value or _now()).astimezone(timezone.utc).isoformat(timespec="seconds")


def normalize_domain(value: str) -> str:
    """Return a canonical ASCII DNS name without inferring parent ownership."""
    if (not isinstance(value, str) or not value or len(value) > 1024
            or any(ch.isspace() or ord(ch) < 32 for ch in value)
            or any(ch in value for ch in "/\\:@?#")):
        raise DomainOwnershipError("domain_name_invalid")
    raw = value[:-1] if value.endswith(".") else value
    if not raw or raw.endswith("."):
        raise DomainOwnershipError("domain_name_invalid")
    try:
        labels = [label.encode("idna").decode("ascii").lower()
                  for label in raw.split(".")]
    except UnicodeError:
        raise DomainOwnershipError("domain_name_invalid") from None
    if (len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels)
            or len(".".join(labels)) > 253):
        raise DomainOwnershipError("domain_name_invalid")
    return ".".join(labels)


class DomainOwnershipError(ValueError):
    """A stable reason code suitable for a sanitized response."""

    def __init__(self, code):
        self.code = code if isinstance(code, str) else "domain_operation_unavailable"
        super().__init__(self.code)


class DomainOwnershipStore:
    """Private, account-unique domain map with bounded verification and history."""

    def __init__(self, path, *, account_is_active, clock=_now,
                 authorization_coordinator=None):
        self.path = Path(path)
        self.root = self.path.parent.resolve(strict=False)
        if not callable(account_is_active) or not callable(clock):
            raise ValueError("domain_ownership_configuration_invalid")
        self._account_is_active = account_is_active
        self._clock = clock
        self.authorization_coordinator = authorization_coordinator

    def _connect(self, *, create=False):
        if self.path.is_symlink():
            raise DomainOwnershipError("domain_store_path_invalid")
        resolved_parent = self.path.parent.resolve(strict=True)
        if resolved_parent != self.root or self.path.name in {"", ".", ".."}:
            raise DomainOwnershipError("domain_store_path_invalid")
        if not self.path.exists():
            if not create:
                raise DomainOwnershipError("domain_store_unavailable")
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                descriptor = os.open(self.path, flags, 0o600)
                os.close(descriptor)
            except FileExistsError:
                pass
            except OSError:
                raise DomainOwnershipError("domain_store_unavailable") from None
        try:
            metadata = self.path.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                raise DomainOwnershipError("domain_store_path_invalid")
            if os.name != "nt" and (stat.S_IMODE(metadata.st_mode) & 0o077
                    or hasattr(os, "geteuid") and metadata.st_uid != os.geteuid()):
                raise DomainOwnershipError("domain_store_permissions_invalid")
            if self.authorization_coordinator is not None:
                from .authorization_coordinator import coordinated_sqlite_connect
                db = coordinated_sqlite_connect(
                    self.path, coordinator=self.authorization_coordinator,
                    timeout=5, isolation_level=None)
            else:
                db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        except DomainOwnershipError:
            raise
        except (OSError, sqlite3.Error):
            raise DomainOwnershipError("domain_store_unavailable") from None
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=5000")
        return db

    def initialize_schema(self):
        self.root.mkdir(parents=True, exist_ok=True)
        db = self._connect(create=True)
        try:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS domain_ownership_schema (
                    version INTEGER NOT NULL CHECK(version=1));
                INSERT INTO domain_ownership_schema(version)
                    SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM domain_ownership_schema);
                CREATE TABLE IF NOT EXISTS core_domain_ownership (
                    id TEXT PRIMARY KEY,
                    canonical_domain TEXT NOT NULL UNIQUE COLLATE BINARY,
                    account_id TEXT,
                    state TEXT NOT NULL CHECK(state IN
                        ('pending_verification','active','expired','unlinked')),
                    associated_by TEXT NOT NULL,
                    associated_at TEXT NOT NULL,
                    verification_method TEXT,
                    verified_at TEXT,
                    verification_expires_at TEXT,
                    verification_token_hash TEXT,
                    verification_requested_by TEXT,
                    verification_failures INTEGER NOT NULL DEFAULT 0
                        CHECK(verification_failures >= 0),
                    admin_reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS domain_ownership_account_state
                    ON core_domain_ownership(account_id,state,canonical_domain);
                CREATE TABLE IF NOT EXISTS core_domain_service_links (
                    id TEXT PRIMARY KEY,
                    domain_id TEXT NOT NULL REFERENCES core_domain_ownership(id),
                    account_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL CHECK(plugin_id IN ('domain-watcher','maily')),
                    service_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('active','unlinked')),
                    linked_by TEXT NOT NULL,
                    linked_at TEXT NOT NULL,
                    UNIQUE(domain_id,plugin_id,resource_id)
                );
                CREATE TABLE IF NOT EXISTS core_domain_ownership_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL,
                    domain_id TEXT,
                    canonical_domain TEXT NOT NULL,
                    account_id TEXT,
                    actor_hash TEXT NOT NULL,
                    event TEXT NOT NULL,
                    result TEXT NOT NULL,
                    reason_code TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS domain_ownership_events_lookup
                    ON core_domain_ownership_events(domain_id,occurred_at DESC,event_id DESC);
            """)
            version = db.execute("SELECT version FROM domain_ownership_schema LIMIT 1").fetchone()
            if version is None or version[0] != 1:
                raise DomainOwnershipError("domain_store_schema_unsupported")
        except DomainOwnershipError:
            raise
        except sqlite3.Error:
            raise DomainOwnershipError("domain_store_schema_unavailable") from None
        finally:
            db.close()
        if os.name != "nt":
            self.path.chmod(0o600)

    def _active_account(self, account_id):
        try:
            return self._account_is_active(account_id) is True
        except Exception:
            return False

    @staticmethod
    def _actor_hash(actor_id):
        if not isinstance(actor_id, str) or not actor_id:
            raise DomainOwnershipError("actor_required")
        return hashlib.sha256(actor_id.encode("utf-8")).hexdigest()[:24]

    @staticmethod
    def _row(row):
        return dict(row) if row is not None else None

    @staticmethod
    def _event(db, *, domain_id, domain, account_id, actor_hash, event,
               result, reason_code=""):
        db.execute("""INSERT INTO core_domain_ownership_events
            (occurred_at,domain_id,canonical_domain,account_id,actor_hash,event,result,reason_code)
            VALUES(?,?,?,?,?,?,?,?)""",
            (_stamp(), domain_id, domain, account_id, actor_hash, event, result,
             reason_code[:64]))

    def list_for_account(self, account_id, *, search="", state="", service="",
                         page=1, page_size=50):
        if not isinstance(account_id, str) or not account_id:
            raise DomainOwnershipError("account_context_invalid")
        if (not isinstance(search, str) or len(search) > 253
                or state not in {"", "active", "pending_verification", "expired"}
                or service not in {"", "domain-watcher", "maily"}
                or type(page) is not int or not 1 <= page <= 10000
                or type(page_size) is not int or not 1 <= page_size <= 100):
            raise DomainOwnershipError("domain_filter_invalid")
        now = _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            expired = db.execute("""SELECT id,canonical_domain,account_id,verification_requested_by
                FROM core_domain_ownership WHERE account_id=? AND state='pending_verification'
                AND verification_expires_at<=?""", (account_id, now)).fetchall()
            for row in expired:
                db.execute("""UPDATE core_domain_ownership SET state='expired',
                    verification_token_hash=NULL,updated_at=?
                    WHERE id=? AND state='pending_verification'""", (now, row["id"]))
                self._event(db, domain_id=row["id"], domain=row["canonical_domain"],
                    account_id=account_id, actor_hash=self._actor_hash(row["verification_requested_by"] or "core"),
                    event="verification.expired", result="expired", reason_code="verification_expired")
            conditions = ["d.account_id=?", "d.state!='unlinked'"]
            params = [account_id]
            if state:
                conditions.append("d.state=?")
                params.append(state)
            if search:
                escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                conditions.append("d.canonical_domain LIKE ? ESCAPE '\\'")
                params.append("%" + escaped.casefold() + "%")
            if service:
                conditions.append("EXISTS (SELECT 1 FROM core_domain_service_links l "
                                  "WHERE l.domain_id=d.id AND l.account_id=d.account_id "
                                  "AND l.plugin_id=? AND l.state='active')")
                params.append(service)
            where = " AND ".join(conditions)
            total = db.execute("SELECT COUNT(*) FROM core_domain_ownership d WHERE " + where,
                               params).fetchone()[0]
            rows = db.execute("""SELECT d.id,d.canonical_domain,d.account_id,d.state,d.associated_by,
                d.associated_at,d.verification_method,d.verified_at,d.verification_expires_at,
                d.admin_reason,d.created_at,d.updated_at FROM core_domain_ownership d WHERE """
                + where + " ORDER BY d.canonical_domain LIMIT ? OFFSET ?",
                (*params, page_size, (page - 1) * page_size)).fetchall()
            output = []
            for row in rows:
                value = dict(row)
                value["service_links"] = [dict(link) for link in db.execute(
                    """SELECT id,plugin_id,service_id,resource_id,resource_type,state,linked_at
                       FROM core_domain_service_links WHERE domain_id=? AND account_id=?
                         AND state='active' ORDER BY plugin_id,linked_at""",
                    (row["id"], account_id)).fetchall()]
                output.append(value)
            db.commit()
            return {"rows": tuple(output), "total": total, "page": page,
                    "page_size": page_size}
        except DomainOwnershipError:
            db.rollback()
            raise
        except Exception:
            db.rollback()
            raise DomainOwnershipError("domain_list_unavailable") from None
        finally:
            db.close()

    def history(self, domain_id, account_id, *, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise DomainOwnershipError("domain_history_limit_invalid")
        db = self._connect()
        try:
            domain = db.execute("SELECT canonical_domain FROM core_domain_ownership WHERE id=? AND account_id=?",
                                (domain_id, account_id)).fetchone()
            if domain is None:
                return ()
            rows = db.execute("""SELECT occurred_at,actor_hash,event,result,reason_code
                FROM core_domain_ownership_events WHERE domain_id=? AND account_id=?
                ORDER BY occurred_at DESC,event_id DESC LIMIT ?""",
                (domain_id, account_id, limit)).fetchall()
            return tuple(dict(row) for row in rows)
        except sqlite3.Error:
            raise DomainOwnershipError("domain_history_unavailable") from None
        finally:
            db.close()

    def get_for_account(self, domain_id, account_id):
        db = self._connect()
        try:
            row = db.execute("""SELECT id,canonical_domain,account_id,state,verified_at,
                verification_method FROM core_domain_ownership
                WHERE id=? AND account_id=? AND state='active'""", (domain_id, account_id)).fetchone()
            return dict(row) if row else None
        except sqlite3.Error:
            raise DomainOwnershipError("domain_list_unavailable") from None
        finally:
            db.close()

    def service_links(self, domain_id, account_id):
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute("""SELECT id,plugin_id,service_id,
                resource_id,resource_type,state,linked_at FROM core_domain_service_links
                WHERE domain_id=? AND account_id=? AND state='active' ORDER BY plugin_id,linked_at""",
                (domain_id, account_id)).fetchall())
        except sqlite3.Error:
            raise DomainOwnershipError("domain_service_list_unavailable") from None
        finally:
            db.close()

    def link_service_resource(self, *, domain_id, account_id, actor_id, plugin_id,
                              service_id, resource_id, resource_type):
        allowed_types = {"domain-watcher": "domain", "maily": "maily.domain"}
        if (plugin_id not in _ALLOWED_SERVICE_PROVIDERS
                or resource_type != allowed_types[plugin_id]
                or not isinstance(service_id, str) or not service_id
                or not isinstance(resource_id, str) or not resource_id):
            raise DomainOwnershipError("domain_service_binding_invalid")
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT canonical_domain FROM core_domain_ownership "
                             "WHERE id=? AND account_id=? AND state='active'",
                             (domain_id, account_id)).fetchone()
            if row is None:
                raise DomainOwnershipError("domain_not_found")
            link_id = "dln_" + uuid4().hex
            db.execute("""INSERT INTO core_domain_service_links
                (id,domain_id,account_id,plugin_id,service_id,resource_id,resource_type,
                 state,linked_by,linked_at) VALUES(?,?,?,?,?,?,?,'active',?,?)
                ON CONFLICT(domain_id,plugin_id,resource_id) DO UPDATE SET
                  account_id=excluded.account_id,service_id=excluded.service_id,
                  resource_type=excluded.resource_type,state='active',linked_by=excluded.linked_by,
                  linked_at=excluded.linked_at""",
                (link_id, domain_id, account_id, plugin_id, service_id, resource_id,
                 resource_type, actor_hash, now))
            self._event(db, domain_id=domain_id, domain=row["canonical_domain"],
                account_id=account_id, actor_hash=actor_hash,
                event="service.resource_linked", result="linked",
                reason_code="explicit_resource_binding")
            db.commit()
            return {"id": link_id, "plugin_id": plugin_id, "resource_id": resource_id}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.IntegrityError:
            db.rollback()
            raise DomainOwnershipError("domain_service_binding_conflict") from None
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_service_binding_unavailable") from None
        finally:
            db.close()

    def unlink_service_resource(self, *, link_id, domain_id, account_id, actor_id):
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT d.canonical_domain FROM core_domain_service_links l
                JOIN core_domain_ownership d ON d.id=l.domain_id
                WHERE l.id=? AND l.domain_id=? AND l.account_id=? AND l.state='active'
                  AND d.account_id=? AND d.state='active'""",
                (link_id, domain_id, account_id, account_id)).fetchone()
            if row is None:
                raise DomainOwnershipError("domain_service_link_not_found")
            db.execute("UPDATE core_domain_service_links SET state='unlinked' WHERE id=?",
                       (link_id,))
            self._event(db, domain_id=domain_id, domain=row["canonical_domain"],
                account_id=account_id, actor_hash=actor_hash,
                event="service.resource_unlinked", result="unlinked")
            db.commit()
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_service_unlink_unavailable") from None
        finally:
            db.close()

    def associate_admin(self, account_id, domain_name, actor_id, reason, *, confirmed):
        domain = normalize_domain(domain_name)
        reason = self._safe_reason(reason)
        if confirmed is not True:
            raise DomainOwnershipError("admin_association_confirmation_required")
        if not self._active_account(account_id):
            raise DomainOwnershipError("account_unavailable")
        actor_hash = self._actor_hash(actor_id)
        now = _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM core_domain_ownership WHERE canonical_domain=?",
                             (domain,)).fetchone()
            if row and row["state"] == "active":
                if row["account_id"] != account_id:
                    raise DomainOwnershipError("domain_unavailable")
                self._event(db, domain_id=row["id"], domain=domain,
                    account_id=account_id, actor_hash=actor_hash,
                    event="association.already_present", result="recorded")
                db.commit()
                return {"id": row["id"], "state": "active", "existing": True}
            if row and row["state"] == "pending_verification" and row["account_id"] != account_id:
                raise DomainOwnershipError("domain_unavailable")
            if row:
                domain_id = row["id"]
                db.execute("""UPDATE core_domain_ownership SET account_id=?,state='active',
                    associated_by=?,associated_at=?,verification_method='administrative',
                    verified_at=?,verification_expires_at=NULL,verification_token_hash=NULL,
                    verification_requested_by=NULL,admin_reason=?,updated_at=? WHERE id=?""",
                    (account_id, actor_hash, now, now, reason, now, domain_id))
                db.execute("UPDATE core_domain_service_links SET state='unlinked' WHERE domain_id=?",
                           (domain_id,))
            else:
                domain_id = "dom_" + uuid4().hex
                db.execute("""INSERT INTO core_domain_ownership
                    (id,canonical_domain,account_id,state,associated_by,associated_at,
                     verification_method,verified_at,admin_reason,created_at,updated_at)
                    VALUES(?,?,?,'active',?,?,'administrative',?,?,?,?)""",
                    (domain_id, domain, account_id, actor_hash, now, now, reason, now, now))
            self._event(db, domain_id=domain_id, domain=domain, account_id=account_id,
                actor_hash=actor_hash, event="association.created", result="created",
                reason_code="administrative_association")
            db.commit()
            return {"id": domain_id, "state": "active", "existing": False}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.IntegrityError:
            db.rollback()
            raise DomainOwnershipError("domain_unavailable") from None
        except Exception:
            db.rollback()
            raise DomainOwnershipError("domain_association_unavailable") from None
        finally:
            db.close()

    def request_client_verification(self, account_id, domain_name, actor_id):
        domain = normalize_domain(domain_name)
        if not self._active_account(account_id):
            raise DomainOwnershipError("account_unavailable")
        actor_hash = self._actor_hash(actor_id)
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        now_dt = self._clock()
        now = _stamp(now_dt)
        expires = _stamp(now_dt + _VERIFY_TTL)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM core_domain_ownership WHERE canonical_domain=?",
                             (domain,)).fetchone()
            if row and row["state"] == "active":
                if row["account_id"] != account_id:
                    raise DomainOwnershipError("domain_unavailable")
                db.commit()
                return {"id": row["id"], "state": "active", "already_associated": True}
            if row and row["state"] == "pending_verification" and row["account_id"] != account_id:
                raise DomainOwnershipError("domain_unavailable")
            if row:
                domain_id = row["id"]
                db.execute("""UPDATE core_domain_ownership SET account_id=?,state='pending_verification',
                    associated_by=?,associated_at=?,verification_method=NULL,verified_at=NULL,
                    verification_expires_at=?,verification_token_hash=?,verification_requested_by=?,
                    verification_failures=0,admin_reason='',updated_at=? WHERE id=?""",
                    (account_id, actor_hash, now, expires, token_hash, actor_hash, now, domain_id))
            else:
                domain_id = "dom_" + uuid4().hex
                db.execute("""INSERT INTO core_domain_ownership
                    (id,canonical_domain,account_id,state,associated_by,associated_at,
                     verification_expires_at,verification_token_hash,verification_requested_by,
                     created_at,updated_at)
                    VALUES(?,?,?,'pending_verification',?,?,?,?,?,?,?)""",
                    (domain_id, domain, account_id, actor_hash, now, expires, token_hash,
                     actor_hash, now, now))
            self._event(db, domain_id=domain_id, domain=domain, account_id=account_id,
                actor_hash=actor_hash, event="verification.requested", result="pending")
            db.commit()
            return {"id": domain_id, "state": "pending_verification", "token": token,
                    "expires_at": expires, "verification_name": "_47flare-verify." + domain,
                    "already_associated": False}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.IntegrityError:
            db.rollback()
            raise DomainOwnershipError("domain_unavailable") from None
        except Exception:
            db.rollback()
            raise DomainOwnershipError("domain_request_unavailable") from None
        finally:
            db.close()

    def verify_client_domain(self, account_id, domain_id, token, actor_id, resolver):
        if (not isinstance(domain_id, str) or not re.fullmatch(r"dom_[a-f0-9]{32}", domain_id)
                or not isinstance(token, str) or not 20 <= len(token) <= 128
                or re.fullmatch(r"[A-Za-z0-9_-]+", token) is None):
            raise DomainOwnershipError("verification_token_invalid")
        if not self._active_account(account_id):
            raise DomainOwnershipError("account_unavailable")
        db = self._connect()
        try:
            row = db.execute("""SELECT id,canonical_domain,state,verification_token_hash,
                verification_expires_at,verification_failures FROM core_domain_ownership
                WHERE id=? AND account_id=?""", (domain_id, account_id)).fetchone()
        except sqlite3.Error:
            raise DomainOwnershipError("domain_verify_unavailable") from None
        finally:
            db.close()
        if (row is None or row["state"] != "pending_verification"
                or row["verification_token_hash"] is None):
            raise DomainOwnershipError("verification_not_pending")
        if row["verification_failures"] >= 10:
            self._expire(row["id"], account_id, actor_id)
            raise DomainOwnershipError("verification_attempts_exceeded")
        now_dt = self._clock()
        if not row["verification_expires_at"] or row["verification_expires_at"] <= _stamp(now_dt):
            self._expire(row["id"], account_id, actor_id)
            raise DomainOwnershipError("verification_expired")
        supplied_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        if not hmac.compare_digest(supplied_hash, row["verification_token_hash"]):
            self._failed_attempt(row["id"], account_id, actor_id, "verification_token_invalid")
            raise DomainOwnershipError("verification_token_invalid")
        try:
            resolution = resolver.query("_47flare-verify." + row["canonical_domain"], "TXT")
            values = {item.value for item in resolution.records}
        except Exception as exc:
            code = getattr(exc, "code", "")
            code = code if isinstance(code, str) and re.fullmatch(r"dns_[a-z0-9_]{1,60}", code) else "dns_lookup_unavailable"
            self._failed_attempt(row["id"], account_id, actor_id, code)
            raise DomainOwnershipError(code) from None
        expected = '"' + token + '"'
        if expected not in values:
            self._failed_attempt(row["id"], account_id, actor_id, "verification_record_not_found")
            raise DomainOwnershipError("verification_record_not_found")
        if not self._active_account(account_id):
            raise DomainOwnershipError("account_unavailable")
        actor_hash, now = self._actor_hash(actor_id), _stamp(now_dt)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute("""UPDATE core_domain_ownership SET state='active',
                verification_method='dns_txt',verified_at=?,verification_token_hash=NULL,
                verification_expires_at=NULL,verification_requested_by=NULL,updated_at=?
                WHERE id=? AND account_id=? AND state='pending_verification'
                  AND verification_token_hash=? AND verification_expires_at>?""",
                (now, now, row["id"], account_id, supplied_hash, now))
            if cursor.rowcount != 1:
                raise DomainOwnershipError("verification_not_pending")
            self._event(db, domain_id=row["id"], domain=row["canonical_domain"],
                account_id=account_id, actor_hash=actor_hash,
                event="verification.completed", result="verified")
            db.commit()
            return {"id": row["id"], "domain": row["canonical_domain"], "state": "active"}
        except DomainOwnershipError:
            db.rollback()
            raise
        except Exception:
            db.rollback()
            raise DomainOwnershipError("domain_verify_unavailable") from None
        finally:
            db.close()

    def unlink_admin(self, domain_id, account_id, actor_id, domain_confirmation, reason):
        reason = self._safe_reason(reason)
        if not isinstance(domain_id, str) or not re.fullmatch(r"dom_[a-f0-9]{32}", domain_id):
            raise DomainOwnershipError("domain_not_found")
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT canonical_domain FROM core_domain_ownership WHERE id=? AND account_id=? AND state='active'",
                             (domain_id, account_id)).fetchone()
            if row is None:
                raise DomainOwnershipError("domain_not_found")
            if normalize_domain(domain_confirmation) != row["canonical_domain"]:
                raise DomainOwnershipError("domain_confirmation_mismatch")
            db.execute("""UPDATE core_domain_ownership SET account_id=NULL,state='unlinked',
                verification_token_hash=NULL,verification_expires_at=NULL,admin_reason=?,updated_at=?
                WHERE id=? AND account_id=? AND state='active'""",
                (reason, now, domain_id, account_id))
            db.execute("UPDATE core_domain_service_links SET state='unlinked' WHERE domain_id=?",
                       (domain_id,))
            self._event(db, domain_id=domain_id, domain=row["canonical_domain"],
                account_id=account_id, actor_hash=actor_hash,
                event="association.unlinked", result="unlinked")
            db.commit()
            return {"id": domain_id, "state": "unlinked"}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_unlink_unavailable") from None
        finally:
            db.close()

    def transfer_admin(self, domain_id, source_account_id, target_account_id,
                       actor_id, domain_confirmation, reason):
        reason = self._safe_reason(reason)
        if (not isinstance(domain_id, str)
                or not re.fullmatch(r"dom_[a-f0-9]{32}", domain_id)
                or source_account_id == target_account_id):
            raise DomainOwnershipError("domain_transfer_invalid")
        if (not self._active_account(source_account_id)
                or not self._active_account(target_account_id)):
            raise DomainOwnershipError("account_unavailable")
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT canonical_domain FROM core_domain_ownership
                WHERE id=? AND account_id=? AND state='active'""", (domain_id, source_account_id)).fetchone()
            if row is None:
                raise DomainOwnershipError("domain_not_found")
            if normalize_domain(domain_confirmation) != row["canonical_domain"]:
                raise DomainOwnershipError("domain_confirmation_mismatch")
            if not self._active_account(target_account_id):
                raise DomainOwnershipError("account_unavailable")
            cursor = db.execute("""UPDATE core_domain_ownership SET account_id=?,
                associated_by=?,associated_at=?,verification_method='administrative',
                verified_at=?,admin_reason=?,updated_at=?
                WHERE id=? AND account_id=? AND state='active'""", (target_account_id, actor_hash, now, now, reason, now,
                 domain_id, source_account_id))
            if cursor.rowcount != 1:
                raise DomainOwnershipError("domain_transfer_conflict")
            db.execute("UPDATE core_domain_service_links SET state='unlinked' WHERE domain_id=?",
                       (domain_id,))
            self._event(db, domain_id=domain_id, domain=row["canonical_domain"],
                account_id=source_account_id, actor_hash=actor_hash,
                event="association.transferred_out", result="revoked",
                reason_code="administrative_transfer")
            self._event(db, domain_id=domain_id, domain=row["canonical_domain"],
                account_id=target_account_id, actor_hash=actor_hash,
                event="association.transferred_in", result="accepted",
                reason_code="administrative_transfer")
            db.commit()
            return {"id": domain_id, "state": "active"}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_transfer_unavailable") from None
        finally:
            db.close()

    def _expire(self, domain_id, account_id, actor_id):
        now = _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT canonical_domain FROM core_domain_ownership WHERE id=? AND account_id=? AND state='pending_verification'",
                             (domain_id, account_id)).fetchone()
            if row:
                db.execute("UPDATE core_domain_ownership SET state='expired',verification_token_hash=NULL,updated_at=? WHERE id=?",
                           (now, domain_id))
                self._event(db, domain_id=domain_id, domain=row["canonical_domain"],
                    account_id=account_id, actor_hash=self._actor_hash(actor_id),
                    event="verification.expired", result="expired", reason_code="verification_expired")
            db.commit()
        except Exception:
            db.rollback()
            raise DomainOwnershipError("domain_expiration_unavailable") from None
        finally:
            db.close()

    def _failed_attempt(self, domain_id, account_id, actor_id, reason):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT canonical_domain,verification_failures FROM core_domain_ownership "
                             "WHERE id=? AND account_id=? AND state='pending_verification'",
                             (domain_id, account_id)).fetchone()
            if row:
                failures = row["verification_failures"] + 1
                if failures >= 10:
                    db.execute("UPDATE core_domain_ownership SET verification_failures=?,state='expired',"
                               "verification_token_hash=NULL,updated_at=? WHERE id=?",
                               (failures, _stamp(self._clock()), domain_id))
                else:
                    db.execute("UPDATE core_domain_ownership SET verification_failures=?,updated_at=? WHERE id=?",
                               (failures, _stamp(self._clock()), domain_id))
                self._event(db, domain_id=domain_id, domain=row["canonical_domain"],
                    account_id=account_id, actor_hash=self._actor_hash(actor_id),
                    event="verification.failed", result="failed", reason_code=reason)
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    @staticmethod
    def _safe_reason(value):
        if (not isinstance(value, str) or not 5 <= len(value.strip()) <= 300
                or any(ord(ch) < 32 for ch in value)):
            raise DomainOwnershipError("administrative_reason_required")
        normalized = " ".join(value.split())
        if re.search(r"(?i)(password|passwd|token|secret|private.?key|credential)", normalized):
            raise DomainOwnershipError("administrative_reason_invalid")
        return normalized


class DomainOwnershipDirectory:
    """Read-only plugin capability; each view is bound to one approved plugin."""

    def __init__(self, store, *, identity, authorization, client_context,
                 account_context_resolver, service_id_resolver,
                 service_is_active, plugin_is_active, audit=None):
        self._store = store
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_context_resolver = account_context_resolver
        self._service_id_resolver = service_id_resolver
        self._service_is_active = service_is_active
        self._plugin_is_active = plugin_is_active
        self._audit = audit

    def for_plugin(self, plugin_id):
        if plugin_id not in _PLUGIN_DOMAIN_SERVICES:
            raise ValueError("domain_directory_plugin_not_supported")
        return _PluginDomainOwnershipView(self, plugin_id)


class _PluginDomainOwnershipView:
    __slots__ = ("_directory", "_plugin_id")

    def __init__(self, directory, plugin_id):
        self._directory, self._plugin_id = directory, plugin_id

    def list_domains(self, *, context=None, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise DomainOwnershipError("domain_list_limit_invalid")
        host, plugin_id = self._directory, self._plugin_id
        identity = host._identity.current_identity()
        if identity is None or identity.authenticated is not True:
            raise DomainOwnershipError("authentication_required")
        if host._plugin_is_active(plugin_id) is not True:
            raise DomainOwnershipError("plugin_unavailable")
        required_permission, service_key, resource_type = _PLUGIN_DOMAIN_SERVICES[plugin_id]
        if identity.role == "client":
            current = host._client_context()
            if not isinstance(current, ClientContext) or (context is not None and context != current):
                raise DomainOwnershipError("account_context_invalid")
            client = current
        elif identity.role == "superadmin":
            if not isinstance(context, ClientContext):
                raise DomainOwnershipError("account_context_required")
            try:
                resolved = host._account_context_resolver(context.access_account_id)
            except Exception:
                resolved = None
            if resolved != context:
                raise DomainOwnershipError("account_context_invalid")
            client = resolved
        else:
            raise DomainOwnershipError("identity_inactive")

        service_id = host._service_id_resolver(
            client.access_account_id, service_key, plugin_id)
        if (not service_id or host._service_is_active(
                client.access_account_id, service_id, plugin_id) is not True):
            raise DomainOwnershipError("service_inactive")
        try:
            decision = host._authorization.authorize(AuthorizationRequest(
                identity=identity, permission=required_permission, client=client,
                resource_type=resource_type))
        except Exception:
            raise DomainOwnershipError("permission_denied") from None
        if getattr(decision, "allowed", False) is not True:
            raise DomainOwnershipError("permission_denied")
        page = host._store.list_for_account(
            client.access_account_id,
            service=plugin_id if identity.role == "client" else "",
            page=1, page_size=limit)
        output = []
        for row in page["rows"]:
            links = [link for link in row["service_links"]
                     if identity.role == "superadmin" or link["plugin_id"] == plugin_id]
            if identity.role == "client" and not links:
                continue
            output.append({"id": row["id"], "domain": row["canonical_domain"],
                           "state": row["state"],
                           "verification_method": row["verification_method"],
                           "verified_at": row["verified_at"],
                           "services": tuple({"plugin_id": link["plugin_id"],
                                              "resource_type": link["resource_type"],
                                              "resource_id": link["resource_id"]}
                                             for link in links)})
        if host._audit is not None:
            emit_domain_core_audit(host._audit, identity,
                "domain.ownership_directory_read", "success",
                account_id=client.access_account_id,
                metadata={"service": service_key, "count": len(output)})
        return tuple(output)
