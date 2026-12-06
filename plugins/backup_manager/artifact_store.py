"""Private, bounded, disk-backed ZIP storage for customer downloads."""
from __future__ import annotations

import os
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile
import threading
import time
import zipfile
from contextlib import closing


class ArtifactStoreError(RuntimeError):
    pass


class PrivateArtifactStore:
    def __init__(self, root: str | Path | None = None):
        base = Path(root) if root is not None else Path(tempfile.gettempdir()) / "47flare-backup-manager"
        if base.is_symlink():
            raise ArtifactStoreError("artifact_root_invalid")
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not base.is_dir() or base.is_symlink():
            raise ArtifactStoreError("artifact_root_invalid")
        self.root = base.resolve(strict=True)
        self._check_private(self.root, directory=True)
        self.index = self.root / "artifacts.sqlite3"
        if self.index.is_symlink():
            raise ArtifactStoreError("artifact_index_invalid")
        self._lock = threading.RLock()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT PRIMARY KEY, account_id TEXT NOT NULL, service_id TEXT NOT NULL,
                site_id TEXT NOT NULL, database_ids TEXT NOT NULL, filename TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('writing','ready')),
                size_bytes INTEGER NOT NULL, reserved_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                storage_resource_id TEXT, storage_revision INTEGER,
                storage_service_id TEXT)""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(artifacts)")}
            if "bundle_json" not in columns:
                db.execute("ALTER TABLE artifacts ADD COLUMN bundle_json TEXT")
            if "storage_resource_id" not in columns:
                db.execute("ALTER TABLE artifacts ADD COLUMN storage_resource_id TEXT")
            if "storage_revision" not in columns:
                db.execute("ALTER TABLE artifacts ADD COLUMN storage_revision INTEGER")
            if "storage_service_id" not in columns:
                db.execute("ALTER TABLE artifacts ADD COLUMN storage_service_id TEXT")
            db.execute("CREATE INDEX IF NOT EXISTS artifacts_account ON artifacts(account_id,state,expires_at)")
            db.execute("""CREATE TABLE IF NOT EXISTS action_requests (
                account_id TEXT NOT NULL, key_hash TEXT NOT NULL, binding_hash TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','completed','failed')),
                archive_id TEXT, expires_at INTEGER NOT NULL,
                PRIMARY KEY(account_id,key_hash))""")
            db.execute("CREATE INDEX IF NOT EXISTS action_requests_expiry ON action_requests(expires_at)")
            action_columns = {row[1] for row in db.execute(
                "PRAGMA table_info(action_requests)")}
            for name, declaration in (
                    ("command_hash", "TEXT"),
                    ("command_binding_digest", "TEXT"),
                    ("result_json", "TEXT")):
                if name not in action_columns:
                    db.execute(f"ALTER TABLE action_requests ADD COLUMN {name} {declaration}")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS action_requests_command "
                       "ON action_requests(command_hash) WHERE command_hash IS NOT NULL")
            db.commit()
        self._check_private(self.index, directory=False, allow_missing=False)

    @staticmethod
    def _check_private(path: Path, *, directory: bool, allow_missing=False):
        if path.is_symlink():
            raise ArtifactStoreError("artifact_path_invalid")
        if allow_missing and not path.exists():
            return
        info = path.stat()
        if directory != stat.S_ISDIR(info.st_mode):
            raise ArtifactStoreError("artifact_path_invalid")
        if os.name != "nt" and (info.st_uid != os.geteuid()
                                 or stat.S_IMODE(info.st_mode) & 0o077):
            raise ArtifactStoreError("artifact_permissions_invalid")

    def _connect(self):
        old = os.umask(0o077) if os.name != "nt" else None
        try:
            db = sqlite3.connect(self.index, timeout=10, isolation_level=None)
        finally:
            if old is not None:
                os.umask(old)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def create(self, *, account_id, service_id, site_id, database_ids, expires_at,
               chunks, max_archive_bytes=1024**3, max_account_bytes=2 * 1024**3,
               max_global_bytes=8 * 1024**3, max_service_bytes=2 * 1024**3,
               max_artifacts=8,
               before_publish=None, bundle=None, expected_layout=None,
               idempotency_key=None, idempotency_binding=None,
               action_command_id=None, action_binding_digest=None,
               receipt_result_factory=None):
        if not all(isinstance(value, str) and value for value in (account_id, service_id, site_id)):
            raise ArtifactStoreError("artifact_scope_invalid")
        if (type(max_archive_bytes) is not int or max_archive_bytes < 1
                or type(max_account_bytes) is not int or max_account_bytes < max_archive_bytes
                or type(max_global_bytes) is not int or max_global_bytes < max_archive_bytes
                or type(max_service_bytes) is not int or max_service_bytes < max_archive_bytes
                or type(max_artifacts) is not int or max_artifacts < 1):
            raise ArtifactStoreError("artifact_limit_invalid")
        if type(expires_at) is not int or expires_at <= int(time.time()):
            raise ArtifactStoreError("artifact_expiry_invalid")
        if (idempotency_key is None) != (idempotency_binding is None):
            raise ArtifactStoreError("artifact_idempotency_invalid")
        if ((action_command_id is None) != (action_binding_digest is None)
                or (action_command_id is not None and (
                    not isinstance(action_command_id, str)
                    or not 1 <= len(action_command_id) <= 256
                    or not isinstance(action_binding_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", action_binding_digest)
                    or not callable(receipt_result_factory)
                    or idempotency_key is None))
                or (action_command_id is None and receipt_result_factory is not None)):
            raise ArtifactStoreError("artifact_action_receipt_invalid")
        key_hash = binding_hash = None
        command_hash = None
        if idempotency_key is not None:
            if (not isinstance(idempotency_key, str) or not 16 <= len(idempotency_key) <= 128
                    or not isinstance(idempotency_binding, dict)):
                raise ArtifactStoreError("artifact_idempotency_invalid")
            try:
                binding_json = json.dumps(idempotency_binding, sort_keys=True,
                                          separators=(",", ":"), ensure_ascii=True)
            except (TypeError, ValueError):
                raise ArtifactStoreError("artifact_idempotency_invalid") from None
            key_hash = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
            binding_hash = hashlib.sha256(binding_json.encode("ascii")).hexdigest()
        if action_command_id is not None:
            command_hash = hashlib.sha256(action_command_id.encode("utf-8")).hexdigest()
        artifact_id = secrets.token_urlsafe(32)
        filename = artifact_id + ".zip"
        temporary = self.root / (artifact_id + ".partial")
        final = self.root / filename
        now = int(time.time())
        self.cleanup_expired(now=now)
        with self._lock:
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM artifacts WHERE expires_at<=?", (now,))
                # Successful operation keys are durable tombstones. This prevents a
                # delayed Core retry from recreating a ZIP after its artifact expires
                # or is revoked. Failed/pending claims are bounded to their TTL.
                db.execute("DELETE FROM action_requests WHERE state!='completed' AND expires_at<=?",
                           (now,))
                if key_hash is not None:
                    prior = db.execute("SELECT binding_hash,state,archive_id,command_hash,"
                                       "command_binding_digest FROM action_requests "
                                       "WHERE account_id=? AND key_hash=?",
                                       (account_id, key_hash)).fetchone()
                    if prior is not None:
                        if prior["binding_hash"] != binding_hash:
                            db.rollback()
                            raise ArtifactStoreError("artifact_idempotency_conflict")
                        if action_command_id is not None and (
                                prior["command_hash"] != command_hash
                                or prior["command_binding_digest"] != action_binding_digest):
                            db.rollback()
                            raise ArtifactStoreError("artifact_idempotency_conflict")
                        if prior["state"] == "completed":
                            existing = db.execute("SELECT id,filename,state,expires_at FROM artifacts "
                                                  "WHERE id=? AND account_id=? AND state='ready'",
                                                  (prior["archive_id"], account_id)).fetchone()
                            if existing is not None and existing["expires_at"] > now:
                                candidate = self.root / existing["filename"]
                                if (candidate.parent.resolve() == self.root
                                        and candidate.is_file() and not candidate.is_symlink()):
                                    db.commit()
                                    return existing["id"]
                            db.rollback()
                            raise ArtifactStoreError("artifact_idempotency_result_unavailable")
                        db.rollback()
                        raise ArtifactStoreError("artifact_idempotency_in_progress"
                                                 if prior["state"] == "pending"
                                                 else "artifact_idempotency_failed")
                account = db.execute("SELECT COUNT(*) count,COALESCE(SUM(reserved_bytes),0) bytes FROM artifacts WHERE account_id=?",
                                     (account_id,)).fetchone()
                global_bytes = db.execute("SELECT COALESCE(SUM(reserved_bytes),0) FROM artifacts").fetchone()[0]
                service_bytes = db.execute("SELECT COALESCE(SUM(reserved_bytes),0) FROM artifacts WHERE service_id=?",
                                           (service_id,)).fetchone()[0]
                if (account["count"] >= max_artifacts
                        or account["bytes"] + max_archive_bytes > max_account_bytes
                        or global_bytes + max_archive_bytes > max_global_bytes
                        or service_bytes + max_archive_bytes > max_service_bytes):
                    db.rollback()
                    raise ArtifactStoreError("artifact_quota_exceeded")
                db.execute("INSERT INTO artifacts(id,account_id,service_id,site_id,database_ids,filename,state,size_bytes,reserved_bytes,created_at,expires_at,bundle_json) "
                           "VALUES(?,?,?,?,?,?,'writing',0,?,?,?,?)",
                           (artifact_id, account_id, service_id, site_id,
                            json.dumps(list(database_ids), separators=(",", ":")), filename,
                            max_archive_bytes, now, expires_at,
                            json.dumps(bundle, separators=(",", ":")) if bundle else None))
                if key_hash is not None:
                    db.execute("INSERT INTO action_requests(account_id,key_hash,binding_hash,state,archive_id,expires_at,"
                               "command_hash,command_binding_digest) VALUES(?,?,?,'pending',?,?,?,?)",
                               (account_id, key_hash, binding_hash, artifact_id,
                                max(expires_at, now + 86400), command_hash,
                                action_binding_digest))
                db.commit()
            finally:
                db.close()
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            written = 0
            with os.fdopen(fd, "wb") as stream:
                for chunk in chunks:
                    if not isinstance(chunk, bytes) or not chunk:
                        if chunk == b"":
                            continue
                        raise ArtifactStoreError("artifact_chunk_invalid")
                    written += len(chunk)
                    if written > max_archive_bytes:
                        raise ArtifactStoreError("artifact_size_limit")
                    stream.write(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            if written < 22:
                raise ArtifactStoreError("artifact_zip_invalid")
            with zipfile.ZipFile(temporary, "r") as archive:
                names = archive.namelist()
                if (not names or len(names) > 6000 or len(set(names)) != len(names)
                        or any(name.startswith(("/", "\\")) or "\\" in name
                               or ":" in name or "\x00" in name
                               or any(part in ("", ".", "..") for part in name.split("/"))
                               for name in names)
                        or sum(info.file_size for info in archive.infolist()) > 2 * 1024**3):
                    raise ArtifactStoreError("artifact_zip_contents_invalid")
                if expected_layout is None:
                    complete = (any(name.startswith("site/") for name in names)
                                and all("database/" + db_id + ".sql" in names for db_id in database_ids))
                else:
                    roots = expected_layout.get("roots", [])
                    sql_paths = expected_layout.get("sql_paths", [])
                    complete = (bool(roots) and all(any(name.startswith(root + "/files/") for name in names)
                                                     and any(name in names for name in expected_layout["site_sql"][root])
                                                     for root in roots)
                                and all(path in names for path in sql_paths)
                                and all(any(name.startswith(root + "/files/") or name in expected_layout["site_sql"][root]
                                            for root in roots) for name in names))
                if not complete:
                    raise ArtifactStoreError("artifact_zip_incomplete")
                if expected_layout is None and any(not (name.startswith("site/") or name.startswith("database/"))
                       for name in names):
                    raise ArtifactStoreError("artifact_zip_member_invalid")
                for item in archive.infolist():
                    mode = item.external_attr >> 16
                    file_type = stat.S_IFMT(mode)
                    if (stat.S_ISLNK(mode) or file_type not in (0, stat.S_IFREG, stat.S_IFDIR)
                            or item.file_size > 512 * 1024 * 1024):
                        raise ArtifactStoreError("artifact_zip_member_invalid")
                    if (expected_layout is None and item.filename.startswith("database/") and item.filename[9:] not in {
                            item_id + ".sql" for item_id in database_ids}):
                        raise ArtifactStoreError("artifact_zip_member_invalid")
                bad_member = archive.testzip()
                if bad_member is not None:
                    raise ArtifactStoreError("artifact_zip_crc_invalid")
            if callable(before_publish):
                before_publish()
            os.replace(temporary, final)
            self._check_private(final, directory=False)
            receipt_json = None
            if action_command_id is not None:
                receipt = receipt_result_factory({
                    "id": artifact_id, "size_bytes": written,
                    "created_at": now, "expires_at": expires_at,
                })
                if not isinstance(receipt, dict):
                    raise ArtifactStoreError("artifact_action_receipt_invalid")
                try:
                    receipt_json = json.dumps(receipt, sort_keys=True,
                                              separators=(",", ":"),
                                              ensure_ascii=True, allow_nan=False)
                except (TypeError, ValueError):
                    raise ArtifactStoreError("artifact_action_receipt_invalid") from None
                if len(receipt_json) > 8192:
                    raise ArtifactStoreError("artifact_action_receipt_invalid")
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE artifacts SET state='ready',size_bytes=?,reserved_bytes=? WHERE id=? AND state='writing'",
                           (written, written, artifact_id))
                if key_hash is not None:
                    db.execute("UPDATE action_requests SET state='completed',expires_at=9223372036854775807,"
                               "result_json=? "
                               "WHERE account_id=? "
                               "AND key_hash=? AND state='pending' AND archive_id=? "
                               "AND command_hash IS ? AND command_binding_digest IS ?",
                               (receipt_json, account_id, key_hash, artifact_id,
                                command_hash, action_binding_digest))
                    if db.execute("SELECT changes()").fetchone()[0] != 1:
                        raise ArtifactStoreError("artifact_action_receipt_invalid")
                db.commit()
            return artifact_id
        except Exception:
            temporary.unlink(missing_ok=True)
            final.unlink(missing_ok=True)
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM artifacts WHERE id=?", (artifact_id,))
                if key_hash is not None:
                    db.execute("UPDATE action_requests SET state='failed',"
                               "expires_at=CASE WHEN command_hash IS NOT NULL THEN "
                               "9223372036854775807 ELSE expires_at END "
                               "WHERE account_id=? "
                               "AND key_hash=? AND state='pending' AND archive_id=?",
                               (account_id, key_hash, artifact_id))
                db.commit()
            raise

    def assistant_action_receipt(self, *, command_id, binding_digest):
        """Return a closed, owner-private receipt shape for Core reconciliation."""
        if (not isinstance(command_id, str) or not 1 <= len(command_id) <= 256
                or not isinstance(binding_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", binding_digest)):
            raise ArtifactStoreError("artifact_action_receipt_invalid")
        command_hash = hashlib.sha256(command_id.encode("utf-8")).hexdigest()
        with closing(self._connect()) as db:
            row = db.execute("SELECT state,command_binding_digest,result_json "
                             "FROM action_requests WHERE command_hash=?",
                             (command_hash,)).fetchone()
        if row is None:
            return {"status": "pending", "binding_digest": binding_digest}
        if row["command_binding_digest"] != binding_digest:
            raise ArtifactStoreError("artifact_action_receipt_binding_mismatch")
        if row["state"] == "completed":
            try:
                result = json.loads(row["result_json"])
            except (TypeError, ValueError):
                raise ArtifactStoreError("artifact_action_receipt_invalid") from None
            if not isinstance(result, dict):
                raise ArtifactStoreError("artifact_action_receipt_invalid")
            return {"status": "completed", "binding_digest": binding_digest,
                    "result": result}
        if row["state"] in {"pending", "failed"}:
            return {"status": row["state"], "binding_digest": binding_digest}
        raise ArtifactStoreError("artifact_action_receipt_invalid")

    def metadata(self, artifact_id, *, account_id):
        if not isinstance(artifact_id, str) or not artifact_id:
            return None
        self.cleanup_expired()
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM artifacts WHERE id=? AND account_id=? AND state='ready'",
                             (artifact_id, account_id)).fetchone()
        return None if row is None else dict(row)

    def lookup_state(self, artifact_id, *, account_id, now=None):
        """Return only owner-scoped state; foreign and absent IDs are indistinguishable."""
        if not isinstance(artifact_id, str) or not artifact_id or not isinstance(account_id, str):
            return "missing"
        stamp = int(time.time() if now is None else now)
        with closing(self._connect()) as db:
            row = db.execute("SELECT state,expires_at FROM artifacts WHERE id=? AND account_id=?",
                             (artifact_id, account_id)).fetchone()
        if row is None:
            return "missing"
        if row["expires_at"] <= stamp:
            return "expired"
        if row["state"] != "ready":
            return "missing"
        return "ready"

    def count_expired(self, *, now=None):
        """Count expired artifacts before bounded audit aggregation and cleanup."""
        stamp = int(time.time() if now is None else now)
        with closing(self._connect()) as db:
            return db.execute("SELECT COUNT(*) FROM artifacts WHERE expires_at<=? AND state='ready'",
                              (stamp,)).fetchone()[0]

    def metadata_for_admin(self, artifact_id):
        self.cleanup_expired()
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM artifacts WHERE id=? AND state='ready'",
                             (artifact_id,)).fetchone()
        return None if row is None else dict(row)

    def expired_metadata(self, *, now=None, limit=128):
        """Return bounded expired rows before their protected ZIPs are removed."""
        stamp = int(time.time() if now is None else now)
        if type(limit) is not int or not 1 <= limit <= 256:
            return []
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM artifacts WHERE expires_at<=? AND state='ready' "
                              "ORDER BY expires_at LIMIT ?", (stamp, limit)).fetchall()
        return [dict(row) for row in rows]

    def pending_storage_metadata(self, *, now=None, limit=128):
        """Return bounded, unmeasured active archives for retry by the worker."""
        stamp = int(time.time() if now is None else now)
        if type(limit) is not int or not 1 <= limit <= 256:
            return []
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM artifacts WHERE state='ready' "
                              "AND expires_at>? AND storage_resource_id IS NULL "
                              "AND storage_service_id IS NOT NULL "
                              "ORDER BY created_at LIMIT ?", (stamp, limit)).fetchall()
        return [dict(row) for row in rows]

    def set_storage_service_id(self, artifact_id, service_id):
        if (not isinstance(artifact_id, str) or not artifact_id
                or not isinstance(service_id, str) or not service_id):
            raise ArtifactStoreError("artifact_registry_binding_invalid")
        with closing(self._connect()) as db:
            db.execute("UPDATE artifacts SET storage_service_id=? "
                       "WHERE id=? AND state='ready' AND storage_resource_id IS NULL",
                       (service_id, artifact_id))
            db.commit()

    def bind_storage_resource(self, artifact_id, resource_id, revision, service_id):
        if (not isinstance(artifact_id, str) or not artifact_id
                or not isinstance(resource_id, str) or not resource_id
                or type(revision) is not int or revision < 1
                or not isinstance(service_id, str) or not service_id):
            raise ArtifactStoreError("artifact_registry_binding_invalid")
        with closing(self._connect()) as db:
            db.execute("UPDATE artifacts SET storage_resource_id=?,storage_revision=?,storage_service_id=? "
                       "WHERE id=? AND state='ready'",
                       (resource_id, revision, service_id, artifact_id))
            db.commit()

    def file_usage_bytes(self, record):
        """Return current ZIP length, or None when the protected file is missing."""
        if not isinstance(record, dict):
            return None
        artifact_id, filename = record.get("id"), record.get("filename")
        if (not isinstance(artifact_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,64}", artifact_id)
                or filename != artifact_id + ".zip"):
            raise ArtifactStoreError("artifact_path_invalid")
        path = self.root / filename
        if path.parent.resolve() != self.root or path.is_symlink():
            raise ArtifactStoreError("artifact_path_invalid")
        try:
            info = path.stat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode):
            raise ArtifactStoreError("artifact_path_invalid")
        return info.st_size

    def list_metadata(self, *, account_id, limit=32, cleanup=True):
        if not isinstance(account_id, str) or not account_id or type(limit) is not int or not 1 <= limit <= 32:
            return []
        if cleanup:
            self.cleanup_expired()
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM artifacts WHERE account_id=? AND state='ready' AND expires_at>? "
                              "ORDER BY created_at DESC LIMIT ?",
                              (account_id, int(time.time()), limit)).fetchall()
        return [dict(row) for row in rows]

    def open_read(self, artifact_id, *, account_id):
        record = self.metadata(artifact_id, account_id=account_id)
        if record is None:
            return None
        path = self.root / record["filename"]
        if path.parent.resolve() != self.root:
            raise ArtifactStoreError("artifact_path_invalid")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (os.name != "nt" and
                (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077)):
            os.close(fd)
            raise ArtifactStoreError("artifact_permissions_invalid")
        return os.fdopen(fd, "rb")

    def revoke(self, artifact_id, *, actor_id, reason):
        del actor_id, reason
        with self._lock, closing(self._connect()) as db:
            row = db.execute("SELECT filename FROM artifacts WHERE id=?", (artifact_id,)).fetchone()
            if row is None:
                return False
            db.execute("DELETE FROM artifacts WHERE id=?", (artifact_id,))
            db.commit()
        (self.root / row["filename"]).unlink(missing_ok=True)
        return True

    def cleanup_expired(self, *, now=None, limit=256):
        stamp = int(time.time() if now is None else now)
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ArtifactStoreError("artifact_cleanup_limit_invalid")
        with self._lock:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                rows = db.execute("SELECT id,filename FROM artifacts WHERE expires_at<=? "
                                  "OR (state='writing' AND created_at<=?) "
                                  "ORDER BY CASE WHEN expires_at<=? THEN 0 ELSE 1 END,expires_at LIMIT ?",
                                  (stamp, stamp - 4 * 60 * 60, stamp, limit)).fetchall()
                db.executemany("DELETE FROM artifacts WHERE id=?", ((row["id"],) for row in rows))
                db.commit()
            for row in rows:
                (self.root / row["filename"]).unlink(missing_ok=True)
                (self.root / (row["id"] + ".partial")).unlink(missing_ok=True)
            return len(rows)

    def count(self, *, account_id):
        with closing(self._connect()) as db:
            return db.execute("SELECT COUNT(*) FROM artifacts WHERE account_id=? AND state='ready' AND expires_at>?",
                              (account_id, int(time.time()))).fetchone()[0]
