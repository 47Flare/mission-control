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

from .contracts import (AuthorizationRequest, ClientContext,
                        HostAuthorizedPluginReadContext)


_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_ALLOWED_SERVICE_PROVIDERS = frozenset({"domain-watcher", "maily"})
_VERIFY_TTL = timedelta(hours=24)
_PLUGIN_DOMAIN_SERVICES = {
    "domain-watcher": ("domain-watcher:view", "domain-watcher.domains", "domain"),
    "maily": ("email:view", "maily.email", "maily.domain"),
}
_PLUGIN_DOMAIN_METADATA_KEYS = {"domain-watcher": "fqdn", "maily": "domain"}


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
        reason_code = metadata.get("reason_code")
        if reason_code in {
                "domain_migration_import_evidence_required",
                "domain_migration_plan_approved",
                "domain_migration_parity_invalid",
                "domain_migration_writers_not_frozen",
                "domain_migration_snapshot_unavailable",
                "domain_migration_registry_changed",
                "domain_migration_plan_integrity_failure",
                "domain_migration_plan_requires_review",
                "domain_migration_import_evidence_invalid"}:
            safe_metadata["reason_code"] = reason_code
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
        fields = {"actor_hash": actor_ref, "result": result}
        if "reason_code" in safe_metadata:
            fields["metadata"] = safe_metadata
        emit(core_event, fields)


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
                CREATE TABLE IF NOT EXISTS core_domain_migration_control (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    core_frozen INTEGER NOT NULL CHECK(core_frozen IN (0,1)),
                    operation_id TEXT,
                    actor_hash TEXT,
                    reason TEXT NOT NULL DEFAULT '',
                    frozen_at TEXT,
                    plugin_writer_state TEXT NOT NULL DEFAULT 'unfrozen'
                        CHECK(plugin_writer_state IN ('unfrozen','frozen')),
                    plugin_ack_at TEXT,
                    plugin_parity_snapshot_id TEXT,
                    plugin_parity_checksum TEXT,
                    plugin_parity_at TEXT,
                    plugin_import_verified INTEGER NOT NULL DEFAULT 0
                        CHECK(plugin_import_verified IN (0,1)),
                    plugin_import_plan_digest TEXT,
                    domainer_writer_active INTEGER NOT NULL DEFAULT 0
                        CHECK(domainer_writer_active IN (0,1)),
                    legacy_read_retired INTEGER NOT NULL DEFAULT 0
                        CHECK(legacy_read_retired IN (0,1)),
                    crosswalk_revision INTEGER NOT NULL DEFAULT 0 CHECK(crosswalk_revision>=0),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS core_domain_migration_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL,
                    schema_version INTEGER NOT NULL CHECK(schema_version=1),
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    complete INTEGER NOT NULL CHECK(complete IN (0,1)),
                    sections_json TEXT NOT NULL,
                    checksum TEXT NOT NULL,
                    created_by_ref TEXT NOT NULL,
                    event_watermark INTEGER NOT NULL DEFAULT 0,
                    registry_audit_watermark INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS core_domain_migration_snapshots_expiry
                    ON core_domain_migration_snapshots(expires_at);
                CREATE TABLE IF NOT EXISTS core_domain_migration_snapshot_rows (
                    snapshot_id TEXT NOT NULL REFERENCES core_domain_migration_snapshots(snapshot_id)
                        ON DELETE CASCADE,
                    section TEXT NOT NULL CHECK(section IN
                        ('core_domains','core_service_links','core_ownership_events',
                         'registry_resources','registry_relations','registry_audit')),
                    ordinal INTEGER NOT NULL CHECK(ordinal>=0),
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(snapshot_id,section,ordinal)
                );
                CREATE TABLE IF NOT EXISTS core_domain_migration_crosswalk_staging (
                    proposal_id TEXT PRIMARY KEY,
                    snapshot_id TEXT NOT NULL REFERENCES core_domain_migration_snapshots(snapshot_id),
                    source_domain_id TEXT,
                    plugin_domain_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    canonical_domain TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending_review','rejected')),
                    reason_code TEXT NOT NULL,
                    actor_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(snapshot_id,plugin_domain_id,resource_id)
                );
                CREATE INDEX IF NOT EXISTS core_domain_migration_crosswalk_lookup
                    ON core_domain_migration_crosswalk_staging(snapshot_id,state,created_at);
                CREATE TABLE IF NOT EXISTS core_domain_migration_crosswalk_resolutions (
                    resolution_id TEXT PRIMARY KEY,
                    snapshot_id TEXT NOT NULL REFERENCES core_domain_migration_snapshots(snapshot_id),
                    proposal_id TEXT NOT NULL REFERENCES core_domain_migration_crosswalk_staging(proposal_id),
                    source_domain_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    canonical_domain TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('linked')),
                    actor_hash TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS core_domain_migration_crosswalk_resolution_lookup
                    ON core_domain_migration_crosswalk_resolutions(snapshot_id,proposal_id,created_at);
                CREATE TRIGGER IF NOT EXISTS core_domain_migration_crosswalk_resolutions_no_update
                BEFORE UPDATE ON core_domain_migration_crosswalk_resolutions
                BEGIN
                    SELECT RAISE(ABORT, 'append_only');
                END;
                CREATE TRIGGER IF NOT EXISTS core_domain_migration_crosswalk_resolutions_no_delete
                BEFORE DELETE ON core_domain_migration_crosswalk_resolutions
                BEGIN
                    SELECT RAISE(ABORT, 'append_only');
                END;
                CREATE TABLE IF NOT EXISTS core_domain_migration_import_plans (
                    plan_digest TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL REFERENCES core_domain_migration_snapshots(snapshot_id),
                    snapshot_checksum TEXT NOT NULL,
                    event_watermark INTEGER NOT NULL,
                    registry_audit_watermark INTEGER NOT NULL,
                    expected_target_digest TEXT NOT NULL,
                    domain_count INTEGER NOT NULL CHECK(domain_count>=0),
                    plan_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('approved','verified','rolled_back')),
                    approved_by_hash TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    verified_at TEXT,
                    evidence_json TEXT,
                    crosswalk_revision INTEGER NOT NULL DEFAULT 0 CHECK(crosswalk_revision>=0)
                );
            """)
            db.execute("""INSERT OR IGNORE INTO core_domain_migration_control
                (singleton,core_frozen,operation_id,actor_hash,reason,frozen_at,
                 plugin_writer_state,plugin_ack_at,updated_at)
                VALUES(1,0,NULL,NULL,'',NULL,'unfrozen',NULL,?)""", (_stamp(),))
            control_columns = {row["name"] for row in
                db.execute("PRAGMA table_info(core_domain_migration_control)")}
            if "legacy_read_retired" not in control_columns:
                db.execute("ALTER TABLE core_domain_migration_control ADD COLUMN "
                            "legacy_read_retired INTEGER NOT NULL DEFAULT 0 "
                            "CHECK(legacy_read_retired IN (0,1))")
            for name in ("plugin_parity_snapshot_id", "plugin_parity_checksum", "plugin_parity_at"):
                if name not in control_columns:
                    db.execute(f"ALTER TABLE core_domain_migration_control ADD COLUMN {name} TEXT")
            legacy_parity_contract = "plugin_import_verified" not in control_columns
            if legacy_parity_contract:
                db.execute("ALTER TABLE core_domain_migration_control ADD COLUMN "
                            "plugin_import_verified INTEGER NOT NULL DEFAULT 0 "
                            "CHECK(plugin_import_verified IN (0,1))")
            if "plugin_import_plan_digest" not in control_columns:
                db.execute("ALTER TABLE core_domain_migration_control ADD COLUMN "
                            "plugin_import_plan_digest TEXT")
            if "domainer_writer_active" not in control_columns:
                db.execute("ALTER TABLE core_domain_migration_control ADD COLUMN "
                            "domainer_writer_active INTEGER NOT NULL DEFAULT 0 "
                            "CHECK(domainer_writer_active IN (0,1))")
            if "crosswalk_revision" not in control_columns:
                db.execute("ALTER TABLE core_domain_migration_control ADD COLUMN "
                            "crosswalk_revision INTEGER NOT NULL DEFAULT 0 CHECK(crosswalk_revision>=0)")
            plan_columns = {row["name"] for row in
                db.execute("PRAGMA table_info(core_domain_migration_import_plans)")}
            if "crosswalk_revision" not in plan_columns:
                db.execute("ALTER TABLE core_domain_migration_import_plans ADD COLUMN "
                            "crosswalk_revision INTEGER NOT NULL DEFAULT 0 CHECK(crosswalk_revision>=0)")
            # A legacy checksum is not evidence of a completed import. Clear
            # any value written by the old contract before it can authorize
            # retirement of the read source.
            if legacy_parity_contract:
                db.execute("UPDATE core_domain_migration_control SET "
                           "plugin_parity_snapshot_id=NULL,plugin_parity_checksum=NULL,"
                           "plugin_parity_at=NULL,plugin_import_verified=0 WHERE singleton=1")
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

    @staticmethod
    def _assert_mutations_enabled(db):
        row = db.execute("SELECT core_frozen FROM core_domain_migration_control "
                         "WHERE singleton=1").fetchone()
        if row is not None and row["core_frozen"] == 1:
            raise DomainOwnershipError("domain_ownership_frozen")

    def migration_control(self):
        db = self._connect()
        try:
            row = db.execute("SELECT core_frozen,operation_id,reason,frozen_at,"
                "plugin_writer_state,plugin_ack_at,plugin_parity_snapshot_id,"
                "plugin_parity_checksum,plugin_parity_at,plugin_import_verified,"
                "plugin_import_plan_digest,domainer_writer_active,legacy_read_retired,updated_at "
                "FROM core_domain_migration_control WHERE singleton=1").fetchone()
            return dict(row) if row is not None else None
        except sqlite3.Error:
            raise DomainOwnershipError("domain_migration_control_unavailable") from None
        finally:
            db.close()

    def freeze_core_writer(self, *, actor_id, reason):
        actor_hash, reason, now = self._actor_hash(actor_id), self._safe_reason(reason), _stamp(self._clock())
        operation_id = "dmo_" + uuid4().hex
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            control = db.execute("SELECT core_frozen FROM core_domain_migration_control "
                                 "WHERE singleton=1").fetchone()
            if control is None or control["core_frozen"]:
                raise DomainOwnershipError("domain_migration_already_frozen")
            db.execute("""UPDATE core_domain_migration_control SET core_frozen=1,
                operation_id=?,actor_hash=?,reason=?,frozen_at=?,plugin_writer_state='unfrozen',
                plugin_ack_at=NULL,plugin_parity_snapshot_id=NULL,
                plugin_parity_checksum=NULL,plugin_parity_at=NULL,
                plugin_import_verified=0,plugin_import_plan_digest=NULL,
                updated_at=? WHERE singleton=1""",
                (operation_id, actor_hash, reason, now, now))
            db.commit()
            return {"operation_id": operation_id, "core_frozen": True,
                    "plugin_writer_state": "unfrozen", "frozen_at": now}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_migration_freeze_unavailable") from None
        finally:
            db.close()

    def report_plugin_parity(self, *, operation_id, snapshot_id, actor_id, checksum):
        # A checksum supplied by the plugin proves only that it can produce a
        # 64-character value. This legacy method accepted a dry-run digest and
        # allowed retirement without proving that the import was committed.
        # Keep the method as a compatibility tombstone, but fail closed until a
        # host-owned verifier can read back the persisted import through a
        # plugin-scoped, approved interface and bind it to an approved plan.
        self._actor_hash(actor_id)
        if (not re.fullmatch(r"dmo_[a-f0-9]{32}", operation_id or "")
                or not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id or "")
                or not re.fullmatch(r"[a-f0-9]{64}", checksum or "")):
            raise DomainOwnershipError("domain_migration_parity_invalid")
        raise DomainOwnershipError("domain_migration_import_evidence_required")

    def approve_migration_import_plan(self, *, operation_id, snapshot_id, actor_id,
                                      plan_digest, snapshot_checksum, event_watermark,
                                      registry_audit_watermark, expected_target_digest,
                                      domain_count, plan_json):
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        if (not re.fullmatch(r"dmo_[a-f0-9]{32}", operation_id or "")
                or not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id or "")
                or not re.fullmatch(r"[a-f0-9]{64}", plan_digest or "")
                or not re.fullmatch(r"[a-f0-9]{64}", snapshot_checksum or "")
                or not re.fullmatch(r"[a-f0-9]{64}", expected_target_digest or "")
                or type(event_watermark) is not int or event_watermark < 0
                or type(registry_audit_watermark) is not int or registry_audit_watermark < 0
                or type(domain_count) is not int or domain_count < 0
                or not isinstance(plan_json, str) or len(plan_json) > 2_000_000):
            raise DomainOwnershipError("domain_migration_plan_invalid")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            control = db.execute("SELECT core_frozen,operation_id,plugin_writer_state,crosswalk_revision "
                "FROM core_domain_migration_control WHERE singleton=1").fetchone()
            snapshot = db.execute("SELECT operation_id,complete,expires_at,checksum,event_watermark,"
                "registry_audit_watermark FROM core_domain_migration_snapshots WHERE snapshot_id=?",
                (snapshot_id,)).fetchone()
            if (control is None or control["core_frozen"] != 1
                    or control["operation_id"] != operation_id
                    or control["plugin_writer_state"] != "frozen"):
                raise DomainOwnershipError("domain_migration_writers_not_frozen")
            if (snapshot is None or snapshot["complete"] != 1
                    or snapshot["operation_id"] != operation_id
                    or snapshot["expires_at"] <= now):
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            if (snapshot["checksum"] != snapshot_checksum
                    or snapshot["event_watermark"] != event_watermark
                    or snapshot["registry_audit_watermark"] != registry_audit_watermark):
                raise DomainOwnershipError("domain_migration_plan_snapshot_mismatch")
            existing = db.execute("SELECT state,plan_json,crosswalk_revision FROM core_domain_migration_import_plans "
                "WHERE plan_digest=?", (plan_digest,)).fetchone()
            if existing is not None:
                if (existing["plan_json"] != plan_json
                        or existing["crosswalk_revision"] != control["crosswalk_revision"]
                        or existing["state"] not in {"approved", "verified"}):
                    raise DomainOwnershipError("domain_migration_plan_conflict")
                db.commit()
                return {"plan_digest": plan_digest, "state": existing["state"]}
            db.execute("""INSERT INTO core_domain_migration_import_plans
                (plan_digest,operation_id,snapshot_id,snapshot_checksum,event_watermark,
                 registry_audit_watermark,expected_target_digest,domain_count,plan_json,
                 state,approved_by_hash,approved_at,crosswalk_revision)
                VALUES(?,?,?,?,?,?,?,?,?,'approved',?,?,?)""", (plan_digest, operation_id,
                snapshot_id, snapshot_checksum, event_watermark, registry_audit_watermark,
                expected_target_digest, domain_count, plan_json, actor_hash, now,
                control["crosswalk_revision"]))
            db.commit()
            return {"plan_digest": plan_digest, "state": "approved", "approved_at": now}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_migration_plan_unavailable") from None
        finally:
            db.close()

    def migration_import_plan(self, *, operation_id, snapshot_id, plan_digest):
        if (not isinstance(plan_digest, str)
                or not re.fullmatch(r"[a-f0-9]{64}", plan_digest)):
            raise DomainOwnershipError("domain_migration_plan_invalid")
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM core_domain_migration_import_plans "
                "WHERE plan_digest=? AND operation_id=? AND snapshot_id=?",
                (plan_digest, operation_id, snapshot_id)).fetchone()
            if row is None:
                raise DomainOwnershipError("domain_migration_plan_not_approved")
            return dict(row)
        except DomainOwnershipError:
            raise
        except sqlite3.Error:
            raise DomainOwnershipError("domain_migration_plan_unavailable") from None
        finally:
            db.close()

    def record_migration_import_verification(self, *, operation_id, snapshot_id,
                                             plan_digest, evidence_json, actor_id):
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            control = db.execute("SELECT core_frozen,operation_id,plugin_writer_state,crosswalk_revision "
                "FROM core_domain_migration_control WHERE singleton=1").fetchone()
            plan = db.execute("SELECT state,expected_target_digest,domain_count,crosswalk_revision "
                "FROM core_domain_migration_import_plans "
                "WHERE plan_digest=? AND operation_id=? AND snapshot_id=?",
                (plan_digest, operation_id, snapshot_id)).fetchone()
            if (control is None or control["core_frozen"] != 1
                    or control["operation_id"] != operation_id
                    or control["plugin_writer_state"] != "frozen"):
                raise DomainOwnershipError("domain_migration_writers_not_frozen")
            if (plan is None or plan["state"] not in {"approved", "verified"}
                    or plan["crosswalk_revision"] != control["crosswalk_revision"]):
                raise DomainOwnershipError("domain_migration_plan_not_approved")
            if not isinstance(evidence_json, str) or len(evidence_json) > 64_000:
                raise DomainOwnershipError("domain_migration_import_evidence_invalid")
            evidence = json.loads(evidence_json)
            if (not isinstance(evidence, dict) or evidence.get("verified") is not True
                    or evidence.get("operation_id") != operation_id
                    or evidence.get("snapshot_id") != snapshot_id
                    or evidence.get("plan_digest") != plan_digest
                    or evidence.get("target_digest") != plan["expected_target_digest"]
                    or evidence.get("domain_count") != plan["domain_count"]
                    or evidence.get("writer_state") != "frozen"):
                raise DomainOwnershipError("domain_migration_import_evidence_invalid")
            db.execute("UPDATE core_domain_migration_import_plans SET state='verified',"
                "verified_at=?,evidence_json=? WHERE plan_digest=?", (now, evidence_json, plan_digest))
            db.execute("UPDATE core_domain_migration_control SET plugin_parity_snapshot_id=?,"
                "plugin_parity_checksum=?,plugin_parity_at=?,plugin_import_verified=1,"
                "plugin_import_plan_digest=?,actor_hash=?,updated_at=? WHERE singleton=1",
                (snapshot_id, evidence["target_digest"], now, plan_digest, actor_hash, now))
            db.commit()
            return {"plan_digest": plan_digest, "state": "verified", "verified_at": now}
        except DomainOwnershipError:
            db.rollback()
            raise
        except (sqlite3.Error, ValueError, TypeError, KeyError, json.JSONDecodeError):
            db.rollback()
            raise DomainOwnershipError("domain_migration_import_evidence_unavailable") from None
        finally:
            db.close()

    def record_migration_import_rollback(self, *, operation_id, snapshot_id,
                                         plan_digest, actor_id):
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            control = db.execute("SELECT core_frozen,operation_id,plugin_writer_state,crosswalk_revision,"
                "legacy_read_retired FROM core_domain_migration_control WHERE singleton=1").fetchone()
            plan = db.execute("SELECT state,crosswalk_revision FROM core_domain_migration_import_plans "
                "WHERE plan_digest=? AND operation_id=? AND snapshot_id=?",
                (plan_digest, operation_id, snapshot_id)).fetchone()
            if (control is None or control["core_frozen"] != 1
                    or control["operation_id"] != operation_id
                    or control["plugin_writer_state"] != "frozen"
                    or control["legacy_read_retired"] == 1):
                raise DomainOwnershipError("domain_migration_rollback_not_allowed")
            if (plan is None or plan["state"] not in {"approved", "verified"}
                    or plan["crosswalk_revision"] != control["crosswalk_revision"]):
                raise DomainOwnershipError("domain_migration_plan_not_approved")
            db.execute("UPDATE core_domain_migration_import_plans SET state='rolled_back' "
                "WHERE plan_digest=?", (plan_digest,))
            db.execute("UPDATE core_domain_migration_control SET plugin_parity_snapshot_id=NULL,"
                "plugin_parity_checksum=NULL,plugin_parity_at=NULL,plugin_import_verified=0,"
                "plugin_import_plan_digest=NULL,actor_hash=?,updated_at=? WHERE singleton=1",
                (actor_hash, now))
            db.commit()
            return {"plan_digest": plan_digest, "state": "rolled_back"}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_migration_rollback_unavailable") from None
        finally:
            db.close()

    def report_plugin_writer_state(self, *, operation_id, actor_id, state):
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        if (state not in {"frozen", "unfrozen"}
                or not isinstance(operation_id, str)
                or not re.fullmatch(r"dmo_[a-f0-9]{32}", operation_id)):
            raise DomainOwnershipError("domain_migration_ack_invalid")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT core_frozen,operation_id,plugin_import_verified,"
                "plugin_import_plan_digest,legacy_read_retired,crosswalk_revision FROM core_domain_migration_control "
                             "WHERE singleton=1").fetchone()
            if row is None or row["core_frozen"] != 1 or row["operation_id"] != operation_id:
                raise DomainOwnershipError("domain_migration_operation_mismatch")
            if state == "unfrozen" and row["legacy_read_retired"] == 1:
                plan = db.execute("SELECT state,crosswalk_revision FROM core_domain_migration_import_plans "
                    "WHERE plan_digest=? AND operation_id=?",
                    (row["plugin_import_plan_digest"], operation_id)).fetchone()
                if (plan is None or plan["state"] != "verified"
                        or plan["crosswalk_revision"] != row["crosswalk_revision"]
                        or row["plugin_import_verified"] != 1):
                    raise DomainOwnershipError("domain_migration_cutover_evidence_required")
            elif state == "unfrozen" and row["plugin_import_verified"] == 1:
                plan = db.execute("SELECT state,crosswalk_revision FROM core_domain_migration_import_plans "
                    "WHERE plan_digest=? AND operation_id=?",
                    (row["plugin_import_plan_digest"], operation_id)).fetchone()
                if (plan is None or plan["state"] != "rolled_back"
                        or plan["crosswalk_revision"] != row["crosswalk_revision"]):
                    raise DomainOwnershipError("domain_migration_import_rollback_required")
            if state == "unfrozen" and row["legacy_read_retired"] == 1:
                db.execute("UPDATE core_domain_migration_control SET plugin_writer_state='unfrozen',"
                    "plugin_ack_at=?,domainer_writer_active=1,updated_at=? WHERE singleton=1",
                    (now, now))
                db.commit()
                return {"operation_id": operation_id, "plugin_writer_state": "unfrozen",
                        "domainer_writer_active": True, "acknowledged_at": now}
            db.execute("UPDATE core_domain_migration_control SET plugin_writer_state=?,"
                "plugin_ack_at=?,plugin_parity_snapshot_id=CASE WHEN ?='unfrozen' THEN NULL "
                "ELSE plugin_parity_snapshot_id END,plugin_parity_checksum=CASE WHEN ?='unfrozen' "
                "THEN NULL ELSE plugin_parity_checksum END,plugin_parity_at=CASE WHEN ?='unfrozen' "
                "THEN NULL ELSE plugin_parity_at END,plugin_import_verified=CASE WHEN ?='unfrozen' "
                "THEN 0 ELSE plugin_import_verified END,plugin_import_plan_digest=CASE WHEN ?='unfrozen' "
                "THEN NULL ELSE plugin_import_plan_digest END,updated_at=? WHERE singleton=1",
                (state, now, state, state, state, state, state, now))
            db.commit()
            return {"operation_id": operation_id, "plugin_writer_state": state,
                    "acknowledged_at": now}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_migration_ack_unavailable") from None
        finally:
            db.close()

    def unfreeze_core_writer(self, *, operation_id, actor_id, reason):
        actor_hash, reason, now = self._actor_hash(actor_id), self._safe_reason(reason), _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT core_frozen,operation_id,plugin_writer_state,legacy_read_retired "
                             "FROM core_domain_migration_control WHERE singleton=1").fetchone()
            if (row is None or row["core_frozen"] != 1
                    or row["operation_id"] != operation_id):
                raise DomainOwnershipError("domain_migration_operation_mismatch")
            if row["plugin_writer_state"] != "unfrozen":
                raise DomainOwnershipError("domain_migration_plugin_still_frozen")
            if row["legacy_read_retired"]:
                raise DomainOwnershipError("domain_migration_cutover_requires_recovery")
            db.execute("""UPDATE core_domain_migration_control SET core_frozen=0,
                operation_id=NULL,actor_hash=?,reason=?,frozen_at=NULL,
                plugin_writer_state='unfrozen',plugin_ack_at=NULL,updated_at=?
                WHERE singleton=1""", (actor_hash, reason, now))
            db.commit()
            return {"core_frozen": False, "unfrozen_at": now}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_migration_unfreeze_unavailable") from None
        finally:
            db.close()

    def retire_legacy_read_source(self, *, snapshot_id, operation_id, actor_id, registry_path):
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        db = self._connect()
        try:
            registry_path = Path(registry_path)
            if registry_path.is_symlink() or not registry_path.is_file():
                raise DomainOwnershipError("domain_migration_registry_unavailable")
            db.execute("ATTACH DATABASE ? AS migration_registry", (str(registry_path),))
            db.execute("BEGIN IMMEDIATE")
            control = db.execute("""SELECT core_frozen,operation_id,plugin_writer_state,crosswalk_revision,
                    plugin_parity_snapshot_id,plugin_parity_checksum,plugin_import_verified,
                    plugin_import_plan_digest,legacy_read_retired
                    FROM core_domain_migration_control WHERE singleton=1""").fetchone()
            snapshot = db.execute("SELECT operation_id,complete,expires_at,registry_audit_watermark FROM "
                "core_domain_migration_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
            if (control is not None and control["core_frozen"] == 1
                    and control["operation_id"] == operation_id
                    and control["plugin_writer_state"] == "frozen"
                    and control["plugin_import_verified"] != 1):
                raise DomainOwnershipError("domain_migration_import_evidence_required")
            if (control is None or control["core_frozen"] != 1
                    or control["operation_id"] != operation_id
                    or control["plugin_writer_state"] != "frozen"
                    or control["plugin_parity_snapshot_id"] != snapshot_id
                    or not control["plugin_parity_checksum"]
                    or control["plugin_import_verified"] != 1
                    or control["legacy_read_retired"]):
                raise DomainOwnershipError("domain_migration_writers_not_frozen")
            plan = db.execute("""SELECT state,operation_id,snapshot_id,expected_target_digest,
                    crosswalk_revision,
                    evidence_json FROM core_domain_migration_import_plans
                    WHERE plan_digest=?""", (control["plugin_import_plan_digest"],)).fetchone()
            if (plan is None or plan["state"] != "verified"
                    or plan["operation_id"] != operation_id
                    or plan["snapshot_id"] != snapshot_id
                    or plan["crosswalk_revision"] != control["crosswalk_revision"]
                    or not plan["evidence_json"]):
                raise DomainOwnershipError("domain_migration_import_evidence_required")
            try:
                evidence = json.loads(plan["evidence_json"])
            except (TypeError, ValueError, json.JSONDecodeError):
                evidence = None
            if (not isinstance(evidence, dict) or evidence.get("verified") is not True
                    or evidence.get("snapshot_id") != snapshot_id
                    or evidence.get("target_digest") != plan["expected_target_digest"]
                    or evidence.get("writer_state") != "frozen"):
                raise DomainOwnershipError("domain_migration_import_evidence_required")
            if (snapshot is None or snapshot["complete"] != 1
                    or snapshot["operation_id"] != operation_id
                    or snapshot["expires_at"] <= now):
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            registry_watermark = db.execute("SELECT COALESCE(MAX(id),0) FROM "
                "migration_registry.core_resource_audit").fetchone()[0]
            if registry_watermark != snapshot["registry_audit_watermark"]:
                raise DomainOwnershipError("domain_migration_registry_changed")
            db.execute("UPDATE core_domain_migration_control SET legacy_read_retired=1,"
                "domainer_writer_active=0,"
                "actor_hash=?,updated_at=? WHERE singleton=1", (actor_hash, now))
            db.commit()
            return {"legacy_read_retired": True, "core_frozen": True,
                    "operation_id": operation_id, "retired_at": now}
        except DomainOwnershipError:
            db.rollback()
            raise
        except sqlite3.Error:
            db.rollback()
            raise DomainOwnershipError("domain_migration_cutover_unavailable") from None
        finally:
            try:
                db.execute("DETACH DATABASE migration_registry")
            except sqlite3.Error:
                pass
            db.close()

    def assert_legacy_read_source_available(self):
        db = self._connect()
        try:
            row = db.execute("SELECT legacy_read_retired FROM core_domain_migration_control "
                             "WHERE singleton=1").fetchone()
            if row is None or row["legacy_read_retired"]:
                raise DomainOwnershipError("legacy_domain_source_retired")
        except DomainOwnershipError:
            raise
        except sqlite3.Error:
            raise DomainOwnershipError("domain_migration_control_unavailable") from None
        finally:
            db.close()

    def legacy_read_source_retired(self):
        db = self._connect()
        try:
            row = db.execute("SELECT legacy_read_retired FROM core_domain_migration_control "
                             "WHERE singleton=1").fetchone()
            if row is None:
                raise DomainOwnershipError("domain_migration_control_unavailable")
            return row["legacy_read_retired"] == 1
        except sqlite3.Error:
            raise DomainOwnershipError("domain_migration_control_unavailable") from None
        finally:
            db.close()

    def create_migration_snapshot(self, *, registry_path, actor_id, operation_id,
                                  ttl=timedelta(hours=24)):
        actor_hash = self._actor_hash(actor_id)
        if (not isinstance(operation_id, str)
                or not re.fullmatch(r"dmo_[a-f0-9]{32}", operation_id)
                or not isinstance(ttl, timedelta) or not timedelta(minutes=5) <= ttl <= timedelta(days=7)):
            raise DomainOwnershipError("domain_migration_snapshot_request_invalid")
        registry_path = Path(registry_path)
        if registry_path.is_symlink() or not registry_path.is_file():
            raise DomainOwnershipError("domain_migration_registry_unavailable")
        if os.name != "nt":
            info = registry_path.stat()
            if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid():
                raise DomainOwnershipError("domain_migration_registry_unavailable")
        db = self._connect()
        now_dt = self._clock()
        created_at = _stamp(now_dt)
        expires_at = _stamp(now_dt + ttl)
        snapshot_id = "dms_" + uuid4().hex
        try:
            db.execute("ATTACH DATABASE ? AS migration_registry", (str(registry_path),))
            db.execute("BEGIN IMMEDIATE")
            control = db.execute("SELECT core_frozen,operation_id,plugin_writer_state,crosswalk_revision "
                                 "FROM core_domain_migration_control WHERE singleton=1").fetchone()
            if (control is None or control["core_frozen"] != 1
                    or control["operation_id"] != operation_id
                    or control["plugin_writer_state"] != "frozen"):
                raise DomainOwnershipError("domain_migration_writers_not_frozen")

            sections = {"core_domains": [], "core_service_links": [],
                        "core_ownership_events": [], "registry_resources": [],
                        "registry_relations": [], "registry_audit": []}
            for row in db.execute("""SELECT id,canonical_domain,account_id,state,associated_by,
                    associated_at,verification_method,verified_at,verification_expires_at,
                    verification_token_hash,verification_requested_by,verification_failures,
                    created_at,updated_at FROM core_domain_ownership
                    ORDER BY canonical_domain,id""").fetchall():
                item = dict(row)
                # Only a verifier digest is exported; raw challenge tokens are never stored here.
                if item["state"] != "pending_verification":
                    item["verification_token_hash"] = None
                for actor_field in ("associated_by", "verification_requested_by"):
                    actor_value = item.get(actor_field)
                    item[actor_field] = (hashlib.sha256(actor_value.encode("utf-8", "replace"))
                                         .hexdigest()[:24] if actor_value else None)
                sections["core_domains"].append(item)
            for row in db.execute("""SELECT id,domain_id,account_id,plugin_id,service_id,
                    resource_id,resource_type,state,linked_by,linked_at
                    FROM core_domain_service_links ORDER BY domain_id,plugin_id,resource_id,id""").fetchall():
                sections["core_service_links"].append(dict(row))
            for row in db.execute("""SELECT event_id,occurred_at,domain_id,
                    canonical_domain,account_id,actor_hash,event,result,reason_code
                    FROM core_domain_ownership_events ORDER BY event_id""").fetchall():
                sections["core_ownership_events"].append(dict(row))

            resources = db.execute("""SELECT r.id,r.resource_type,r.account_id,r.provider_id,
                    r.service_id,r.provider_epoch,r.external_ref,r.incarnation,r.status,
                    r.revision,r.created_at,r.updated_at,p.active AS provider_active,
                    p.epoch AS current_epoch,r.metadata_json
                FROM migration_registry.core_resources r
                LEFT JOIN migration_registry.resource_registry_providers p
                    ON p.plugin_id=r.provider_id
                WHERE (r.provider_id='domain-watcher' AND r.resource_type='domain')
                   OR (r.provider_id='maily' AND r.resource_type='maily.domain')
                ORDER BY r.account_id,r.provider_id,r.resource_type,r.external_ref,r.incarnation""").fetchall()
            resource_ids = set()
            for row in resources:
                item = dict(row)
                metadata = json.loads(item.pop("metadata_json") or "{}")
                allowed_key = "fqdn" if item["provider_id"] == "domain-watcher" else "domain"
                value = metadata.get(allowed_key)
                item["metadata"] = ({allowed_key: value}
                    if isinstance(value, str) and len(value) <= 253 else {})
                item["provider_epoch_current"] = item["current_epoch"] == item["provider_epoch"]
                item["provider_active"] = bool(item["provider_active"])
                resource_ids.add(item["id"])
                sections["registry_resources"].append(item)
            relations = db.execute("""SELECT x.id,x.account_id,x.source_id,x.target_id,
                    x.relation_type,x.provider_id,x.provider_epoch,x.status,x.revision,
                    x.created_at,x.updated_at,p.active AS provider_active,
                    p.epoch AS current_epoch,s.resource_type AS source_type,
                    s.status AS source_status,t.resource_type AS target_type,
                    t.status AS target_status
                FROM migration_registry.core_resource_relations x
                LEFT JOIN migration_registry.resource_registry_providers p ON p.plugin_id=x.provider_id
                LEFT JOIN migration_registry.core_resources s ON s.id=x.source_id AND s.account_id=x.account_id
                LEFT JOIN migration_registry.core_resources t ON t.id=x.target_id AND t.account_id=x.account_id
                WHERE x.provider_id IN ('domain-watcher','maily')
                  AND (x.source_id IN (SELECT id FROM migration_registry.core_resources
                       WHERE (provider_id='domain-watcher' AND resource_type='domain')
                          OR (provider_id='maily' AND resource_type='maily.domain'))
                    OR x.target_id IN (SELECT id FROM migration_registry.core_resources
                       WHERE (provider_id='domain-watcher' AND resource_type='domain')
                          OR (provider_id='maily' AND resource_type='maily.domain')))
                ORDER BY x.account_id,x.relation_type,x.id""").fetchall()
            for row in relations:
                item = dict(row)
                item["provider_epoch_current"] = item["current_epoch"] == item["provider_epoch"]
                item["provider_active"] = bool(item["provider_active"])
                sections["registry_relations"].append(item)
            relation_ids = {row["id"] for row in sections["registry_relations"]}
            audit_entity_ids = sorted(resource_ids | relation_ids)
            for offset in range(0, len(audit_entity_ids), 500):
                batch = audit_entity_ids[offset:offset + 500]
                placeholders = ",".join("?" for _ in batch)
                for row in db.execute("""SELECT id,occurred_at,actor_plugin,account_id,
                    event,entity_id,permission,result_count
                    FROM migration_registry.core_resource_audit
                    WHERE entity_id IN (""" + placeholders + ") ORDER BY id",
                    tuple(batch)).fetchall():
                    sections["registry_audit"].append(dict(row))

            db.execute("""INSERT INTO core_domain_migration_snapshots
                (snapshot_id,operation_id,schema_version,created_at,expires_at,complete,
                 sections_json,checksum,created_by_ref,event_watermark,registry_audit_watermark)
                VALUES(?,?,1,?,?,0,'{}','',?,0,0)""",
                (snapshot_id, operation_id, created_at, expires_at, actor_hash))
            section_manifest = {}
            checksum_material = []
            for section, rows in sections.items():
                encoded_rows = []
                section_hasher = hashlib.sha256()
                for ordinal, item in enumerate(rows):
                    encoded = json.dumps(item, ensure_ascii=True, sort_keys=True,
                                         separators=(",", ":"))
                    section_hasher.update(encoded.encode("utf-8") + b"\n")
                    encoded_rows.append((snapshot_id, section, ordinal, encoded))
                    checksum_material.append(section.encode("ascii") + b"\0" +
                                             encoded.encode("utf-8") + b"\n")
                section_manifest[section] = {"count": len(rows),
                                             "sha256": section_hasher.hexdigest()}
                db.executemany("INSERT INTO core_domain_migration_snapshot_rows "
                    "(snapshot_id,section,ordinal,payload_json) VALUES(?,?,?,?)", encoded_rows)
            whole_hash = hashlib.sha256(b"".join(checksum_material)).hexdigest()
            if sum(len(rows) for rows in sections.values()) > 100000:
                raise DomainOwnershipError("domain_migration_snapshot_limit_exceeded")
            event_watermark = db.execute("SELECT COALESCE(MAX(event_id),0) FROM "
                                         "core_domain_ownership_events").fetchone()[0]
            registry_watermark = db.execute("SELECT COALESCE(MAX(id),0) FROM "
                                            "migration_registry.core_resource_audit").fetchone()[0]
            manifest = {"schema_version": 1, "snapshot_id": snapshot_id,
                "operation_id": operation_id, "created_at": created_at,
                "expires_at": expires_at, "complete": True,
                "event_watermark": event_watermark,
                "registry_audit_watermark": registry_watermark,
                "sections": section_manifest, "sha256": whole_hash}
            db.execute("""UPDATE core_domain_migration_snapshots SET complete=1,
                sections_json=?,checksum=?,event_watermark=?,registry_audit_watermark=?
                WHERE snapshot_id=?""",
                (json.dumps(section_manifest, sort_keys=True, separators=(",", ":")),
                 whole_hash, event_watermark, registry_watermark, snapshot_id))
            db.commit()
            return manifest
        except DomainOwnershipError:
            db.rollback()
            raise
        except (sqlite3.Error, OSError, ValueError, TypeError, json.JSONDecodeError):
            db.rollback()
            raise DomainOwnershipError("domain_migration_snapshot_unavailable") from None
        finally:
            try:
                db.execute("DETACH DATABASE migration_registry")
            except sqlite3.Error:
                pass
            db.close()

    def migration_snapshot_page(self, *, snapshot_id, section, cursor=0, limit=100):
        if (not isinstance(snapshot_id, str) or not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id)
                or section not in {"core_domains", "core_service_links",
                                   "core_ownership_events", "registry_resources",
                                   "registry_relations", "registry_audit"}
                or type(cursor) is not int or cursor < 0
                or type(limit) is not int or not 1 <= limit <= 100):
            raise DomainOwnershipError("domain_migration_page_invalid")
        db = self._connect()
        try:
            db.execute("BEGIN")
            manifest = db.execute("SELECT sections_json,complete,expires_at FROM "
                "core_domain_migration_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
            if (manifest is None or manifest["complete"] != 1
                    or manifest["expires_at"] <= _stamp(self._clock())):
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            sections = json.loads(manifest["sections_json"])
            if section not in sections:
                raise DomainOwnershipError("domain_migration_page_invalid")
            rows = db.execute("SELECT ordinal,payload_json FROM core_domain_migration_snapshot_rows "
                "WHERE snapshot_id=? AND section=? AND ordinal>=? ORDER BY ordinal LIMIT ?",
                (snapshot_id, section, cursor, limit + 1)).fetchall()
            page_rows = rows[:limit]
            next_cursor = (page_rows[-1]["ordinal"] + 1
                           if len(rows) > limit and page_rows else None)
            result = {"schema_version": 1, "snapshot_id": snapshot_id,
                    "section": section, "cursor": cursor,
                    "rows": tuple(json.loads(row["payload_json"]) for row in page_rows),
                    "next_cursor": next_cursor, "complete": True,
                    "section_manifest": sections[section]}
            db.commit()
            return result
        except DomainOwnershipError:
            db.rollback()
            raise
        except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError):
            db.rollback()
            raise DomainOwnershipError("domain_migration_snapshot_unavailable") from None
        finally:
            db.close()

    def migration_snapshot_manifest(self, snapshot_id):
        if (not isinstance(snapshot_id, str)
                or not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id)):
            raise DomainOwnershipError("domain_migration_snapshot_unavailable")
        db = self._connect()
        try:
            row = db.execute("""SELECT snapshot_id,operation_id,schema_version,created_at,
                expires_at,complete,sections_json,checksum,event_watermark,
                registry_audit_watermark FROM core_domain_migration_snapshots
                WHERE snapshot_id=?""", (snapshot_id,)).fetchone()
            if row is None or row["complete"] != 1 or row["expires_at"] <= _stamp(self._clock()):
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            sections = json.loads(row["sections_json"])
            return {"schema_version": row["schema_version"],
                "snapshot_id": row["snapshot_id"], "operation_id": row["operation_id"],
                "created_at": row["created_at"], "expires_at": row["expires_at"],
                "complete": True, "event_watermark": row["event_watermark"],
                "registry_audit_watermark": row["registry_audit_watermark"],
                "sections": sections, "sha256": row["checksum"]}
        except DomainOwnershipError:
            raise
        except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError):
            raise DomainOwnershipError("domain_migration_snapshot_unavailable") from None
        finally:
            db.close()

    def stage_migration_crosswalk(self, *, snapshot_id, actor_id, proposals,
                                  service_is_active):
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        if (not isinstance(snapshot_id, str) or not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id)
                or not isinstance(proposals, (tuple, list)) or not 1 <= len(proposals) <= 500
                or not callable(service_is_active)):
            raise DomainOwnershipError("domain_migration_crosswalk_invalid")
        normalized = []
        for item in proposals:
            if (not isinstance(item, dict)
                    or set(item) != {"source_domain_id", "plugin_domain_id", "account_id",
                                     "domain", "resource_id"}):
                raise DomainOwnershipError("domain_migration_crosswalk_invalid")
            source_id, plugin_id, account_id, resource_id = (item.get("source_domain_id"),
                item.get("plugin_domain_id"), item.get("account_id"), item.get("resource_id"))
            if (source_id is not None and (not isinstance(source_id, str)
                    or not re.fullmatch(r"dom_[a-f0-9]{32}", source_id))
                    or not isinstance(plugin_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", plugin_id)
                    or not isinstance(account_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", account_id)
                    or not isinstance(resource_id, str) or not re.fullmatch(r"res_[a-f0-9]{32}", resource_id)):
                raise DomainOwnershipError("domain_migration_crosswalk_invalid")
            normalized.append({"source_domain_id": source_id, "plugin_domain_id": plugin_id,
                "account_id": account_id, "domain": normalize_domain(item.get("domain")),
                "resource_id": resource_id})
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            snap = db.execute("SELECT operation_id,complete,expires_at FROM core_domain_migration_snapshots "
                "WHERE snapshot_id=?", (snapshot_id,)).fetchone()
            if snap is None or snap["complete"] != 1 or snap["expires_at"] <= now:
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            control = db.execute("SELECT core_frozen,operation_id,plugin_writer_state,crosswalk_revision "
                "FROM core_domain_migration_control WHERE singleton=1").fetchone()
            if (control is None or control["core_frozen"] != 1
                    or control["operation_id"] != snap["operation_id"]
                    or control["plugin_writer_state"] != "frozen"):
                raise DomainOwnershipError("domain_migration_writers_not_frozen")
            core_rows = {}
            for row in db.execute("SELECT payload_json FROM core_domain_migration_snapshot_rows "
                "WHERE snapshot_id=? AND section='core_domains'", (snapshot_id,)):
                value = json.loads(row["payload_json"])
                core_rows[value["id"]] = value
            registry_rows = {}
            for row in db.execute("SELECT payload_json FROM core_domain_migration_snapshot_rows "
                "WHERE snapshot_id=? AND section='registry_resources'", (snapshot_id,)):
                value = json.loads(row["payload_json"])
                registry_rows[value["id"]] = value
            output = []
            changes_before_staging = db.total_changes
            for value in normalized:
                reason = "candidate_validated"
                state = "pending_review"
                source = core_rows.get(value["source_domain_id"]) if value["source_domain_id"] else None
                resource = registry_rows.get(value["resource_id"])
                if value["source_domain_id"] and (source is None or source.get("state") != "active"
                        or source.get("account_id") != value["account_id"]
                        or source.get("canonical_domain") != value["domain"]):
                    state, reason = "rejected", "source_domain_mismatch"
                try:
                    service_active = (resource is not None and service_is_active(
                        value["account_id"], resource.get("service_id"), "domain-watcher") is True)
                except Exception:
                    service_active = False
                if state == "pending_review" and (resource is None or resource.get("account_id") != value["account_id"]
                        or resource.get("provider_id") != "domain-watcher"
                        or resource.get("resource_type") != "domain"
                        or resource.get("status") != "active"
                        or resource.get("provider_active") is not True
                        or resource.get("provider_epoch_current") is not True
                        or resource.get("external_ref") != value["plugin_domain_id"]
                        or resource.get("metadata", {}).get("fqdn") != value["domain"]
                        or not service_active):
                    state, reason = "rejected", "registry_resource_mismatch"
                existing = db.execute("SELECT plugin_domain_id,resource_id FROM "
                    "core_domain_migration_crosswalk_staging WHERE snapshot_id=? AND state='pending_review'",
                    (snapshot_id,)).fetchall()
                if state == "pending_review" and any(
                    (row["plugin_domain_id"] == value["plugin_domain_id"] and row["resource_id"] != value["resource_id"])
                    or (row["resource_id"] == value["resource_id"] and row["plugin_domain_id"] != value["plugin_domain_id"])
                    for row in existing):
                    reason = "duplicate_crosswalk_conflict"
                proposal_id = "dwp_" + uuid4().hex
                db.execute("""INSERT OR IGNORE INTO core_domain_migration_crosswalk_staging
                    (proposal_id,snapshot_id,source_domain_id,plugin_domain_id,account_id,
                     canonical_domain,resource_id,state,reason_code,actor_hash,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (proposal_id, snapshot_id,
                     value["source_domain_id"], value["plugin_domain_id"], value["account_id"],
                     value["domain"], value["resource_id"], state, reason, actor_hash, now))
                stored = db.execute("SELECT proposal_id,state,reason_code FROM "
                    "core_domain_migration_crosswalk_staging WHERE snapshot_id=? "
                    "AND plugin_domain_id=? AND resource_id=?",
                    (snapshot_id, value["plugin_domain_id"], value["resource_id"])).fetchone()
                output.append({"proposal_id": stored["proposal_id"],
                               "state": stored["state"],
                               "reason_code": stored["reason_code"]})
            if db.total_changes > changes_before_staging:
                db.execute("UPDATE core_domain_migration_control SET plugin_parity_snapshot_id=NULL,"
                    "plugin_parity_checksum=NULL,plugin_parity_at=NULL,"
                    "crosswalk_revision=crosswalk_revision+1,updated_at=? WHERE singleton=1",
                    (now,))
            db.commit()
            return tuple(output)
        except DomainOwnershipError:
            db.rollback()
            raise
        except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError):
            db.rollback()
            raise DomainOwnershipError("domain_migration_crosswalk_unavailable") from None
        finally:
            db.close()

    def resolve_migration_crosswalk(self, *, snapshot_id, proposal_id, source_domain_id,
                                    account_id, resource_id, actor_id, reason,
                                    service_is_active, resource_is_active):
        """Append a host-reviewed link after revalidating its frozen snapshot and live Registry row."""
        actor_hash, now = self._actor_hash(actor_id), _stamp(self._clock())
        reason = self._safe_reason(reason)
        if (not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id or "")
                or not re.fullmatch(r"dwp_[a-f0-9]{32}", proposal_id or "")
                or not re.fullmatch(r"dom_[a-f0-9]{32}", source_domain_id or "")
                or not isinstance(account_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", account_id)
                or not re.fullmatch(r"res_[a-f0-9]{32}", resource_id or "")
                or not callable(service_is_active) or not callable(resource_is_active)):
            raise DomainOwnershipError("domain_migration_crosswalk_invalid")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            snapshot = db.execute("SELECT operation_id,complete,expires_at FROM "
                "core_domain_migration_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
            control = db.execute("SELECT core_frozen,operation_id,plugin_writer_state,crosswalk_revision "
                "FROM core_domain_migration_control WHERE singleton=1").fetchone()
            proposal = db.execute("SELECT source_domain_id,plugin_domain_id,account_id,canonical_domain "
                "FROM core_domain_migration_crosswalk_staging WHERE proposal_id=? AND snapshot_id=?",
                (proposal_id, snapshot_id)).fetchone()
            if (snapshot is None or snapshot["complete"] != 1 or snapshot["expires_at"] <= now
                    or control is None or control["core_frozen"] != 1
                    or control["operation_id"] != snapshot["operation_id"]
                    or control["plugin_writer_state"] != "frozen"):
                raise DomainOwnershipError("domain_migration_writers_not_frozen")
            if proposal is None:
                raise DomainOwnershipError("domain_migration_crosswalk_invalid")
            if proposal["source_domain_id"] != source_domain_id:
                raise DomainOwnershipError("domain_migration_crosswalk_source_mismatch")
            source = None
            for row in db.execute("SELECT payload_json FROM core_domain_migration_snapshot_rows "
                    "WHERE snapshot_id=? AND section='core_domains'", (snapshot_id,)):
                value = json.loads(row["payload_json"])
                if value.get("id") == source_domain_id:
                    source = value
                    break
            resource = None
            for row in db.execute("SELECT payload_json FROM core_domain_migration_snapshot_rows "
                    "WHERE snapshot_id=? AND section='registry_resources'", (snapshot_id,)):
                value = json.loads(row["payload_json"])
                if value.get("id") == resource_id:
                    resource = value
                    break
            domain = proposal["canonical_domain"]
            if (source is None or source.get("state") != "active"
                    or source.get("account_id") != account_id
                    or source.get("canonical_domain") != domain
                    or resource is None or resource.get("account_id") != account_id
                    or resource.get("provider_id") != "domain-watcher"
                    or resource.get("resource_type") != "domain"
                    or resource.get("status") != "active"
                    or resource.get("provider_active") is not True
                    or resource.get("provider_epoch_current") is not True
                    or resource.get("external_ref") != proposal["plugin_domain_id"]
                    or resource.get("metadata", {}).get("fqdn") != domain):
                raise DomainOwnershipError("domain_migration_registry_mismatch")
            service_id = resource.get("service_id")
            try:
                valid_service = service_is_active(account_id, service_id, "domain-watcher") is True
                valid_resource = resource_is_active(account_id=account_id,
                    plugin_id="domain-watcher", service_id=service_id,
                    resource_type="domain", resource_id=resource_id) is True
            except Exception:
                valid_service = valid_resource = False
            if not valid_service or not valid_resource:
                raise DomainOwnershipError("domain_migration_registry_mismatch")
            duplicates = db.execute("""SELECT r.resolution_id FROM core_domain_migration_crosswalk_resolutions r
                WHERE r.snapshot_id=? AND (r.resource_id=? OR r.source_domain_id=?)
                  AND r.proposal_id<>?
                  AND r.resolution_id=(SELECT x.resolution_id FROM core_domain_migration_crosswalk_resolutions x
                    WHERE x.snapshot_id=r.snapshot_id AND x.proposal_id=r.proposal_id
                    ORDER BY x.created_at DESC,x.rowid DESC LIMIT 1)""",
                (snapshot_id, resource_id, source_domain_id, proposal_id)).fetchone()
            if duplicates is not None:
                raise DomainOwnershipError("domain_migration_crosswalk_ambiguous")
            resolution_id = "dwr_" + uuid4().hex
            db.execute("""INSERT INTO core_domain_migration_crosswalk_resolutions
                (resolution_id,snapshot_id,proposal_id,source_domain_id,account_id,
                 canonical_domain,resource_id,state,actor_hash,reason,created_at)
                VALUES(?,?,?,?,?,?,?,'linked',?,?,?)""", (resolution_id, snapshot_id,
                proposal_id, source_domain_id, account_id, domain, resource_id,
                actor_hash, reason, now))
            db.execute("UPDATE core_domain_migration_control SET plugin_parity_snapshot_id=NULL,"
                "plugin_parity_checksum=NULL,plugin_parity_at=NULL,"
                "crosswalk_revision=crosswalk_revision+1,updated_at=? WHERE singleton=1", (now,))
            db.commit()
            return {"resolution_id": resolution_id, "proposal_id": proposal_id,
                    "state": "linked", "account_id": account_id,
                    "canonical_domain": domain, "resource_id": resource_id}
        except DomainOwnershipError:
            db.rollback()
            raise
        except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError):
            db.rollback()
            raise DomainOwnershipError("domain_migration_crosswalk_unavailable") from None
        finally:
            db.close()

    def list_migration_crosswalk_resolutions(self, *, snapshot_id):
        if not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id or ""):
            raise DomainOwnershipError("domain_migration_snapshot_unavailable")
        db = self._connect()
        try:
            snapshot = db.execute("SELECT complete,expires_at FROM core_domain_migration_snapshots "
                "WHERE snapshot_id=?", (snapshot_id,)).fetchone()
            if snapshot is None or snapshot["complete"] != 1 or snapshot["expires_at"] <= _stamp(self._clock()):
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            control = db.execute("SELECT crosswalk_revision FROM core_domain_migration_control "
                "WHERE singleton=1").fetchone()
            latest = db.execute("""SELECT r.resolution_id,r.proposal_id,r.source_domain_id,
                r.account_id,r.canonical_domain,r.resource_id,r.state,r.created_at
                FROM core_domain_migration_crosswalk_resolutions r
                WHERE r.snapshot_id=? AND r.resolution_id=(SELECT x.resolution_id
                    FROM core_domain_migration_crosswalk_resolutions x
                    WHERE x.snapshot_id=r.snapshot_id AND x.proposal_id=r.proposal_id
                    ORDER BY x.created_at DESC,x.rowid DESC LIMIT 1)
                ORDER BY r.proposal_id""", (snapshot_id,)).fetchall()
            return {"revision": int(control["crosswalk_revision"] if control else 0),
                    "resolutions": tuple(dict(row) for row in latest)}
        except DomainOwnershipError:
            raise
        except sqlite3.Error:
            raise DomainOwnershipError("domain_migration_crosswalk_unavailable") from None
        finally:
            db.close()

    def list_migration_crosswalk(self, *, snapshot_id):
        if (not isinstance(snapshot_id, str)
                or not re.fullmatch(r"dms_[a-f0-9]{32}", snapshot_id)):
            raise DomainOwnershipError("domain_migration_snapshot_unavailable")
        db = self._connect()
        try:
            snapshot = db.execute("SELECT complete,expires_at FROM core_domain_migration_snapshots "
                          "WHERE snapshot_id=?", (snapshot_id,)).fetchone()
            if (snapshot is None or snapshot["complete"] != 1
                    or snapshot["expires_at"] <= _stamp(self._clock())):
                raise DomainOwnershipError("domain_migration_snapshot_unavailable")
            rows = db.execute("""SELECT proposal_id,source_domain_id,plugin_domain_id,
                account_id,canonical_domain,resource_id,state,reason_code,created_at
                FROM core_domain_migration_crosswalk_staging
                WHERE snapshot_id=? ORDER BY created_at,proposal_id""", (snapshot_id,)).fetchall()
            return tuple(dict(row) for row in rows)
        except DomainOwnershipError:
            raise
        except sqlite3.Error:
            raise DomainOwnershipError("domain_migration_crosswalk_unavailable") from None
        finally:
            db.close()

    def list_for_account(self, account_id, *, search="", state="", service="",
                         page=1, page_size=50, service_domains=None):
        self.assert_legacy_read_source_available()
        if not isinstance(account_id, str) or not account_id:
            raise DomainOwnershipError("account_context_invalid")
        if (not isinstance(search, str) or len(search) > 253
                or state not in {"", "active", "pending_verification", "expired"}
                or service not in {"", "domain-watcher", "maily"}
                or type(page) is not int or not 1 <= page <= 10000
                or type(page_size) is not int or not 1 <= page_size <= 100
                or (service_domains is not None and (
                    not isinstance(service_domains, (tuple, list, set, frozenset))
                    or len(service_domains) > 5000
                    or any(not isinstance(value, str) or normalize_domain(value) != value
                           for value in service_domains)))):
            raise DomainOwnershipError("domain_filter_invalid")
        now = _stamp(self._clock())
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            control = db.execute("SELECT core_frozen FROM core_domain_migration_control "
                                 "WHERE singleton=1").fetchone()
            expired = (() if control is not None and control["core_frozen"] == 1 else
                db.execute("""SELECT id,canonical_domain,account_id,verification_requested_by
                    FROM core_domain_ownership WHERE account_id=? AND state='pending_verification'
                    AND verification_expires_at<=?""", (account_id, now)).fetchall())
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
            if service_domains is not None:
                domains = tuple(sorted(set(service_domains)))
                if domains:
                    conditions.append("d.canonical_domain IN (" +
                                      ",".join("?" for _ in domains) + ")")
                    params.extend(domains)
                else:
                    conditions.append("0=1")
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
        self.assert_legacy_read_source_available()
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
        self.assert_legacy_read_source_available()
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
        self.assert_legacy_read_source_available()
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
            self._assert_mutations_enabled(db)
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
                 service_is_active, plugin_is_active,
                 ownership_source_resolver=None, resource_metadata_resolver=None, audit=None):
        self._store = store
        self._identity = identity
        self._authorization = authorization
        self._client_context = client_context
        self._account_context_resolver = account_context_resolver
        self._service_id_resolver = service_id_resolver
        self._service_is_active = service_is_active
        self._plugin_is_active = plugin_is_active
        self._ownership_source_resolver = ownership_source_resolver
        self._resource_metadata_resolver = resource_metadata_resolver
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
            if (not isinstance(current, ClientContext)
                    or current.access_account_id != identity.account_id
                    or (context is not None and context != current)):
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
        if host._store.legacy_read_source_retired():
            return self._list_from_domainer(identity, client, plugin_id,
                service_key, limit)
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

    def _list_from_domainer(self, identity, client, plugin_id, service_key, limit):
        host = self._directory
        resolver = host._ownership_source_resolver
        resource_metadata_resolver = host._resource_metadata_resolver
        required_permission, _, resource_type = _PLUGIN_DOMAIN_SERVICES[plugin_id]
        metadata_key = _PLUGIN_DOMAIN_METADATA_KEYS[plugin_id]
        if not callable(resolver) or not callable(resource_metadata_resolver):
            raise DomainOwnershipError("domain_ownership_provider_unavailable")
        try:
            service_id = host._service_id_resolver(
                client.access_account_id, service_key, plugin_id)
            if (not service_id or host._service_is_active(
                    client.access_account_id, service_id, plugin_id) is not True):
                raise ValueError("service unavailable")
            provider = resolver(plugin_id)
            if provider is None or not callable(getattr(provider, "list_domains", None)):
                raise ValueError("provider unavailable")
            context = HostAuthorizedPluginReadContext(
                account_id=client.access_account_id,
                caller_plugin_id=plugin_id,
                role=identity.role,
                authorization_checked=True,
                service_active=True,
                plugin_active=True)
            result = provider.list_domains(context, limit=limit)
            if not isinstance(result, (tuple, list)) or len(result) > limit:
                raise ValueError("invalid provider result")
            output = []
            seen_domain_ids = set()
            seen_links = set()
            for row in result:
                if (not isinstance(row, dict)
                        or not isinstance(row.get("id"), str)
                        or not isinstance(row.get("domain"), str)
                        or not isinstance(row.get("services"), (tuple, list))):
                    raise ValueError("invalid provider result")
                if row["id"] in seen_domain_ids:
                    raise ValueError("duplicate provider domain")
                seen_domain_ids.add(row["id"])
                canonical_domain = normalize_domain(row["domain"])
                services = []
                for item in row["services"]:
                    if (not isinstance(item, dict)
                            or set(item) != {"plugin_id", "resource_type", "resource_id"}
                            or item.get("plugin_id") not in _PLUGIN_DOMAIN_SERVICES):
                        raise ValueError("invalid provider result")
                    link_key = (item["plugin_id"], item["resource_type"], item["resource_id"])
                    if link_key in seen_links:
                        raise ValueError("duplicate provider resource link")
                    seen_links.add(link_key)
                    linked_plugin = item["plugin_id"]
                    _, _, linked_resource_type = _PLUGIN_DOMAIN_SERVICES[linked_plugin]
                    resource_id = item.get("resource_id")
                    if (item.get("resource_type") != linked_resource_type
                            or not isinstance(resource_id, str) or not resource_id):
                        raise ValueError("invalid provider resource link")
                    if linked_plugin != plugin_id:
                        continue
                    # The Domainer owns canonical domain data after cutover;
                    # Core still checks the exact account/provider/service/type/
                    # epoch/resource in Registry and matches the FQDN metadata.
                    metadata = resource_metadata_resolver(
                        account_id=client.access_account_id, plugin_id=plugin_id,
                        service_id=service_id, resource_type=resource_type,
                        resource_id=resource_id, allowed_metadata_keys=(metadata_key,))
                    if (not isinstance(metadata, dict)
                            or not isinstance(metadata.get(metadata_key), str)
                            or normalize_domain(metadata[metadata_key]) != canonical_domain):
                        raise ValueError("provider resource link is not current")
                    services.append(item)
                services = tuple(services)
                if not services:
                    continue
                output.append({"id": row["id"], "domain": canonical_domain,
                    "state": row.get("state", "unknown"),
                    "verification_method": row.get("verification_method"),
                    "verified_at": row.get("verified_at"),
                    "services": services})
        except DomainOwnershipError:
            raise
        except Exception:
            raise DomainOwnershipError("domain_ownership_provider_unavailable") from None
        # Close revocation races while the provider was running. The response is
        # released only if the same live identity, account context, service and
        # permission still authorize this exact request.
        current = host._identity.current_identity()
        if (current is None or current.authenticated is not True
                or current.subject_id != identity.subject_id
                or current.role != identity.role
                or host._plugin_is_active(plugin_id) is not True):
            raise DomainOwnershipError("permission_denied")
        if (identity.role == "client"
                and current.account_id != client.access_account_id):
            raise DomainOwnershipError("account_context_invalid")
        if identity.role == "client":
            live_client = host._client_context()
        else:
            live_client = host._account_context_resolver(client.access_account_id)
        if live_client != client:
            raise DomainOwnershipError("account_context_invalid")
        try:
            live_service_id = host._service_id_resolver(
                client.access_account_id, service_key, plugin_id)
            live_decision = host._authorization.authorize(AuthorizationRequest(
                identity=current, permission=required_permission, client=live_client,
                resource_type=resource_type))
        except Exception:
            raise DomainOwnershipError("permission_denied") from None
        if (live_service_id != service_id
                or host._service_is_active(client.access_account_id,
                    live_service_id, plugin_id) is not True
                or getattr(live_decision, "allowed", False) is not True):
            raise DomainOwnershipError("permission_denied")
        if host._audit is not None:
            emit_domain_core_audit(host._audit, identity,
                "domain.ownership_directory_read", "success",
                account_id=client.access_account_id,
                metadata={"service": service_key, "count": len(output)})
        return tuple(output)
