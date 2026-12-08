"""Plugin-owned SQLite repository; schema creation is always an explicit host action."""
from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

from .contracts import AgentResult, SftpAccess


class RepositoryUnavailable(RuntimeError):
    pass


class SQLiteAccessRepository:
    """Persistent metadata store. The Core identity/hosting databases are never opened."""

    SCHEMA_VERSION = 4

    def __init__(self, database_path: str | os.PathLike[str]):
        path = Path(database_path)
        if not path.is_absolute():
            raise ValueError("SFTP repository path must be absolute.")
        self.path = path

    def initialize_schema(self):
        """Explicit one-time host/admin action; never called from plugin lifecycle."""
        if not self.path.parent.is_dir() or self.path.parent.is_symlink() or self.path.is_symlink():
            raise RepositoryUnavailable("SFTP repository directory must be pre-created and private.")
        if os.name != "nt" and stat.S_IMODE(self.path.parent.stat().st_mode) & 0o077:
            raise RepositoryUnavailable("SFTP repository directory permissions must be 0700 or stricter.")
        connection = self._connect(create=True)
        try:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS sftp_schema (
                    version INTEGER PRIMARY KEY CHECK (version > 0)
                );
                CREATE TABLE IF NOT EXISTS sftp_accesses (
                    access_id TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    hosting_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    username TEXT NOT NULL DEFAULT '',
                    public_key TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN
                      ('pending','active','revoking','replacing','revoked','unknown')),
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    operation_id TEXT NOT NULL UNIQUE,
                    principal_id TEXT NOT NULL DEFAULT '',
                    pending_public_key TEXT,
                    pending_fingerprint TEXT,
                    pending_operation_id TEXT,
                    registry_resource_id TEXT,
                    registry_revision INTEGER,
                    registry_relation_id TEXT
                );
                CREATE INDEX IF NOT EXISTS sftp_access_scope
                  ON sftp_accesses(client_id, hosting_id, status);
                CREATE UNIQUE INDEX IF NOT EXISTS sftp_one_pending_operation_per_hosting
                  ON sftp_accesses(client_id, hosting_id)
                  WHERE status IN ('pending','revoking','replacing','unknown');
                CREATE TABLE IF NOT EXISTS sftp_operations (
                    operation_id TEXT PRIMARY KEY,
                    access_id TEXT NOT NULL REFERENCES sftp_accesses(access_id),
                    action TEXT NOT NULL CHECK (action IN ('create','revoke','replace')),
                    payload_hash TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('pending','applied','unknown')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS sftp_assistant_action_receipts (
                    command_id TEXT PRIMARY KEY,
                    binding_digest TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    operation_id TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL CHECK(status IN ('pending','uncertain','completed')),
                    result_json TEXT
                );
            """)
            columns = {row[1] for row in connection.execute(
                "PRAGMA table_info(sftp_accesses)")}
            if "registry_resource_id" not in columns:
                connection.execute("ALTER TABLE sftp_accesses ADD COLUMN registry_resource_id TEXT")
            if "registry_revision" not in columns:
                connection.execute("ALTER TABLE sftp_accesses ADD COLUMN registry_revision INTEGER")
            if "principal_id" not in columns:
                connection.execute("ALTER TABLE sftp_accesses ADD COLUMN principal_id TEXT NOT NULL DEFAULT ''")
            if "registry_relation_id" not in columns:
                connection.execute("ALTER TABLE sftp_accesses ADD COLUMN registry_relation_id TEXT")
            connection.execute("INSERT OR IGNORE INTO sftp_schema(version) VALUES (4)")
            version = connection.execute("SELECT MAX(version) FROM sftp_schema").fetchone()[0]
            if version != self.SCHEMA_VERSION:
                raise RepositoryUnavailable("Unsupported SFTP repository schema version.")
            self._secure_file()
        finally:
            connection.close()

    def list_accesses(self, client_id: str, hosting_id: str, limit: int = 100,
                      principal_id: str | None = None):
        if not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("SFTP access page size must be between 1 and 500.")
        with self._connection() as connection:
            if principal_id is None:
                rows = connection.execute(
                    "SELECT * FROM sftp_accesses WHERE client_id=? AND hosting_id=? ORDER BY created_at,access_id LIMIT ?",
                    (client_id, hosting_id, limit)).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM sftp_accesses WHERE client_id=? AND hosting_id=? AND principal_id=? ORDER BY created_at,access_id LIMIT ?",
                    (client_id, hosting_id, principal_id, limit)).fetchall()
        return tuple(self._access(row) for row in rows)

    def get_access(self, access_id: str):
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM sftp_accesses WHERE access_id=?", (access_id,)).fetchone()
        return self._access(row) if row else None

    def find_pending_create(self, client_id: str, hosting_id: str,
                            principal_id: str, label: str, public_key: str):
        """Find the exact pending create that a user may safely retry.

        Reusing its stored operation ID lets the agent deduplicate an earlier
        request whose response was lost, without consuming another access slot.
        """
        with self._connection() as connection:
            rows = connection.execute("""SELECT * FROM sftp_accesses
                WHERE client_id=? AND hosting_id=? AND principal_id=? AND label=?
                  AND public_key=? AND status='pending'
                ORDER BY created_at,access_id LIMIT 2""",
                (client_id, hosting_id, principal_id, label, public_key)).fetchall()
        if len(rows) > 1:
            raise RepositoryUnavailable("More than one matching pending SFTP creation exists.")
        return self._access(rows[0]) if rows else None

    def begin_create(self, access: SftpAccess, idempotency_key: str,
                     max_active_accesses: int | None = None):
        if (max_active_accesses is not None
                and (type(max_active_accesses) is not int or max_active_accesses < 0)):
            raise ValueError("SFTP account access limit is invalid.")
        payload = self._hash((access.client_id, access.hosting_id, access.label,
                              access.public_key, access.fingerprint))
        with self._transaction() as connection:
            existing = self._existing_operation(connection, idempotency_key, "create", payload)
            if existing:
                return self._required_access(connection, existing["access_id"])
            if max_active_accesses is not None:
                active = connection.execute(
                    "SELECT COUNT(*) FROM sftp_accesses WHERE client_id=? AND status!='revoked'",
                    (access.client_id,)).fetchone()[0]
                if active >= max_active_accesses:
                    raise ValueError("The account has reached its SFTP access limit.")
            connection.execute("""INSERT INTO sftp_accesses
                (access_id,client_id,hosting_id,label,public_key,fingerprint,status,created_at,operation_id,principal_id)
                VALUES (?,?,?,?,?,?, 'pending',?,?,?)""",
                (access.access_id, access.client_id, access.hosting_id, access.label,
                 access.public_key, access.fingerprint, access.created_at, idempotency_key,
                 access.principal_id))
            connection.execute("INSERT INTO sftp_operations(operation_id,access_id,action,payload_hash,status) VALUES (?,?, 'create',?,'pending')",
                (idempotency_key, access.access_id, payload))
            return access

    def finish_create(self, access_id: str, result: AgentResult):
        with self._transaction() as connection:
            self._required_operation(connection, result.operation_id, access_id, "create")
            cursor = connection.execute("UPDATE sftp_accesses SET username=?, status='active', pending_operation_id=NULL WHERE access_id=? AND status IN ('pending','unknown')",
                                        (result.username, access_id))
            if cursor.rowcount != 1:
                current = self._required_access(connection, access_id)
                if current.status != "active" or current.username != result.username:
                    raise RepositoryUnavailable("Creation state does not match the agent result.")
            self._mark_applied(connection, result.operation_id)
            return self._required_access(connection, access_id)

    def begin_revoke(self, access_id: str, idempotency_key: str):
        with self._transaction() as connection:
            access = self._required_access(connection, access_id)
            payload = self._hash((access_id, "revoke"))
            existing = self._existing_operation(connection, idempotency_key, "revoke", payload)
            if existing:
                return self._required_access(connection, access_id)
            if access.status != "active":
                raise RepositoryUnavailable("Access is not active for revocation.")
            connection.execute("INSERT INTO sftp_operations(operation_id,access_id,action,payload_hash,status) VALUES (?,?, 'revoke',?,'pending')",
                               (idempotency_key, access_id, payload))
            connection.execute("UPDATE sftp_accesses SET status='revoking', pending_operation_id=? WHERE access_id=? AND status='active'",
                               (idempotency_key, access_id))
            return self._required_access(connection, access_id)

    def finish_revoke(self, access_id: str, result: AgentResult):
        with self._transaction() as connection:
            self._required_operation(connection, result.operation_id, access_id, "revoke")
            cursor = connection.execute("UPDATE sftp_accesses SET status='revoked', revoked_at=CURRENT_TIMESTAMP, pending_operation_id=NULL WHERE access_id=? AND status IN ('revoking','unknown')",
                                        (access_id,))
            if cursor.rowcount != 1 and self._required_access(connection, access_id).status != "revoked":
                raise RepositoryUnavailable("Revocation state does not match the agent result.")
            self._mark_applied(connection, result.operation_id)
            return self._required_access(connection, access_id)

    def begin_replace(self, access_id: str, public_key: str, fingerprint: str,
                      idempotency_key: str):
        with self._transaction() as connection:
            access = self._required_access(connection, access_id)
            payload = self._hash((access_id, public_key, fingerprint))
            existing = self._existing_operation(connection, idempotency_key, "replace", payload)
            if existing:
                return self._required_access(connection, access_id)
            if access.status != "active":
                raise RepositoryUnavailable("Access is not active for key replacement.")
            connection.execute("INSERT INTO sftp_operations(operation_id,access_id,action,payload_hash,status) VALUES (?,?, 'replace',?,'pending')",
                               (idempotency_key, access_id, payload))
            connection.execute("UPDATE sftp_accesses SET status='replacing', pending_public_key=?, pending_fingerprint=?, pending_operation_id=? WHERE access_id=? AND status='active'",
                               (public_key, fingerprint, idempotency_key, access_id))
            return self._required_access(connection, access_id)

    def finish_replace(self, access_id: str, public_key: str, fingerprint: str,
                       result: AgentResult):
        with self._transaction() as connection:
            self._required_operation(connection, result.operation_id, access_id, "replace")
            cursor = connection.execute("UPDATE sftp_accesses SET public_key=?, fingerprint=?, status='active', pending_public_key=NULL, pending_fingerprint=NULL, pending_operation_id=NULL WHERE access_id=? AND status IN ('replacing','unknown')",
                                        (public_key, fingerprint, access_id))
            if cursor.rowcount != 1:
                current = self._required_access(connection, access_id)
                if current.status != "active" or current.fingerprint != fingerprint:
                    raise RepositoryUnavailable("Replacement state does not match the agent result.")
            self._mark_applied(connection, result.operation_id)
            return self._required_access(connection, access_id)

    def set_registry_reference(self, access_id: str, resource_id: str, revision: int):
        if (not isinstance(resource_id, str) or not resource_id
                or type(revision) is not int or revision < 1):
            raise ValueError("Resource Registry reference is invalid.")
        with self._transaction() as connection:
            connection.execute("""UPDATE sftp_accesses
                SET registry_relation_id=CASE WHEN registry_resource_id IS NULL
                    OR registry_resource_id!=? THEN NULL ELSE registry_relation_id END,
                    registry_resource_id=?, registry_revision=? WHERE access_id=?""",
                (resource_id, resource_id, revision, access_id))
            return self._required_access(connection, access_id)

    def set_registry_relation(self, access_id: str, relation_id: str):
        if not isinstance(relation_id, str) or not relation_id:
            raise ValueError("Resource Registry relation reference is invalid.")
        with self._transaction() as connection:
            connection.execute("UPDATE sftp_accesses SET registry_relation_id=? WHERE access_id=?",
                               (relation_id, access_id))
            return self._required_access(connection, access_id)

    def mark_operation_unknown(self, access_id: str, operation_id: str, action: str):
        """Persist an uncertain remote outcome before returning to the caller."""
        if action not in {"create", "revoke", "replace"}:
            raise ValueError("SFTP operation kind is invalid.")
        with self._transaction() as connection:
            self._required_operation(connection, operation_id, access_id, action)
            connection.execute("UPDATE sftp_operations SET status='unknown' WHERE operation_id=?",
                               (operation_id,))
            connection.execute("UPDATE sftp_accesses SET status='unknown', pending_operation_id=? "
                               "WHERE access_id=? AND status IN "
                               "('pending','active','revoking','replacing','revoked','unknown')",
                               (operation_id, access_id))
            return self._required_access(connection, access_id)

    def reserve_assistant_action_receipt(self, command_id: str, binding_digest: str,
                                        action_id: str, operation_id: str):
        self._validate_assistant_receipt_identity(command_id, binding_digest,
                                                   action_id, operation_id)
        expected_operation = {
            "sftp-manager.hosting.create": "create",
            "sftp-manager.access.replace_key": "replace",
            "sftp-manager.access.revoke": "revoke",
        }[action_id]
        with self._transaction() as connection:
            operation = connection.execute(
                "SELECT action FROM sftp_operations WHERE operation_id=?",
                (operation_id,)).fetchone()
            if operation is None or operation["action"] != expected_operation:
                raise RepositoryUnavailable("SFTP action operation is not reserved.")
            existing = connection.execute(
                "SELECT binding_digest,action_id,operation_id,status "
                "FROM sftp_assistant_action_receipts WHERE command_id=?",
                (command_id,)).fetchone()
            if existing is not None:
                if (existing["binding_digest"] != binding_digest
                        or existing["action_id"] != action_id
                        or existing["operation_id"] != operation_id):
                    raise RepositoryUnavailable("SFTP action receipt binding conflicts.")
                return False
            connection.execute("""INSERT INTO sftp_assistant_action_receipts
                (command_id,binding_digest,action_id,operation_id,status)
                VALUES(?,?,?,?,'pending')""",
                (command_id, binding_digest, action_id, operation_id))
            return True

    def complete_assistant_action_receipt(self, command_id: str, binding_digest: str,
                                          result: Mapping[str, object]):
        self._validate_command_binding(command_id, binding_digest)
        if not isinstance(result, Mapping):
            raise ValueError("SFTP action receipt result is invalid.")
        result_json = json.dumps(dict(result), ensure_ascii=False, sort_keys=True,
                                 separators=(",", ":"), allow_nan=False)
        with self._transaction() as connection:
            row = connection.execute("""SELECT r.binding_digest,r.action_id,r.operation_id,r.status,
                r.result_json,o.status AS operation_status,o.action
                FROM sftp_assistant_action_receipts r JOIN sftp_operations o
                  ON o.operation_id=r.operation_id
                WHERE r.command_id=?""", (command_id,)).fetchone()
            expected_operation = {
                "sftp-manager.hosting.create": "create",
                "sftp-manager.access.replace_key": "replace",
                "sftp-manager.access.revoke": "revoke",
            }
            if (row is None or row["binding_digest"] != binding_digest
                    or row["action_id"] not in expected_operation
                    or row["action"] != expected_operation[row["action_id"]]
                    or row["operation_status"] != "applied"):
                raise RepositoryUnavailable("SFTP action receipt cannot be completed.")
            if row["status"] == "completed":
                if row["result_json"] != result_json:
                    raise RepositoryUnavailable("SFTP action receipt result conflicts.")
                return
            connection.execute("""UPDATE sftp_assistant_action_receipts
                SET status='completed',result_json=? WHERE command_id=?
                  AND binding_digest=? AND status IN ('pending','uncertain')""",
                (result_json, command_id, binding_digest))

    def mark_assistant_action_receipt_uncertain(self, command_id: str,
                                               binding_digest: str):
        self._validate_command_binding(command_id, binding_digest)
        with self._transaction() as connection:
            connection.execute("""UPDATE sftp_assistant_action_receipts
                SET status='uncertain' WHERE command_id=? AND binding_digest=?
                  AND status='pending'""", (command_id, binding_digest))

    def get_assistant_action_receipt(self, command_id: str, binding_digest: str):
        self._validate_command_binding(command_id, binding_digest)
        with self._connection() as connection:
            row = connection.execute("""SELECT r.binding_digest,r.action_id,r.status,
                r.result_json,o.action,o.status AS operation_status
                FROM sftp_assistant_action_receipts r JOIN sftp_operations o
                  ON o.operation_id=r.operation_id WHERE r.command_id=?""",
                (command_id,)).fetchone()
        expected_operation = {
            "sftp-manager.hosting.create": "create",
            "sftp-manager.access.replace_key": "replace",
            "sftp-manager.access.revoke": "revoke",
        }
        if (row is None or row["binding_digest"] != binding_digest
                or row["action_id"] not in expected_operation
                or row["action"] != expected_operation[row["action_id"]]
                or (row["status"] == "completed" and row["operation_status"] != "applied")):
            return None
        if row["status"] == "completed":
            try:
                result = json.loads(row["result_json"])
            except (TypeError, ValueError):
                return None
            if not isinstance(result, dict):
                return None
            return {"status": "completed", "binding_digest": binding_digest,
                    "result": result}
        return {"status": "uncertain", "binding_digest": binding_digest}

    @staticmethod
    def _validate_assistant_receipt_identity(command_id, binding_digest,
                                             action_id, operation_id):
        SQLiteAccessRepository._validate_command_binding(command_id, binding_digest)
        if (action_id not in {
                    "sftp-manager.hosting.create",
                    "sftp-manager.access.replace_key",
                    "sftp-manager.access.revoke"}
                or not isinstance(operation_id, str)
                or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                                    operation_id)):
            raise ValueError("SFTP action receipt identity is invalid.")

    @staticmethod
    def _validate_command_binding(command_id, binding_digest):
        if (not isinstance(command_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", command_id)
                or not isinstance(binding_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", binding_digest)):
            raise ValueError("Core action receipt binding is invalid.")

    @contextmanager
    def _transaction(self):
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _connect(self, create=False):
        if not self.path.exists() and not create:
            raise RepositoryUnavailable("SFTP repository has not been initialized by the host.")
        try:
            connection = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA busy_timeout=10000")
            return connection
        except sqlite3.Error as exc:
            raise RepositoryUnavailable("SFTP repository is unavailable.") from exc

    def _secure_file(self):
        if os.name != "nt":
            os.chmod(self.path, 0o600)

    @staticmethod
    def _hash(values):
        return hashlib.sha256("\0".join(values).encode("utf-8")).hexdigest()

    @staticmethod
    def _existing_operation(connection, operation_id, action, payload_hash):
        row = connection.execute("SELECT * FROM sftp_operations WHERE operation_id=?", (operation_id,)).fetchone()
        if row is None:
            return None
        if row["action"] != action or row["payload_hash"] != payload_hash:
            raise ValueError("Idempotency key was reused with a different operation.")
        return row

    @staticmethod
    def _required_operation(connection, operation_id, access_id, action):
        row = connection.execute("SELECT * FROM sftp_operations WHERE operation_id=?", (operation_id,)).fetchone()
        if row is None or row["access_id"] != access_id or row["action"] != action:
            raise RepositoryUnavailable("Operation record does not match the agent result.")
        return row

    @staticmethod
    def _mark_applied(connection, operation_id):
        connection.execute("UPDATE sftp_operations SET status='applied' WHERE operation_id=?", (operation_id,))

    @staticmethod
    def _required_access(connection, access_id):
        row = connection.execute("SELECT * FROM sftp_accesses WHERE access_id=?", (access_id,)).fetchone()
        if row is None:
            raise RepositoryUnavailable("SFTP access record is unavailable.")
        return SQLiteAccessRepository._access(row)

    @staticmethod
    def _access(row):
        return SftpAccess(access_id=row["access_id"], client_id=row["client_id"],
            hosting_id=row["hosting_id"], label=row["label"], username=row["username"],
            public_key=row["public_key"], fingerprint=row["fingerprint"],
            status=row["status"], created_at=row["created_at"],
            principal_id=row["principal_id"],
            revoked_at=row["revoked_at"], operation_id=row["operation_id"],
            registry_resource_id=row["registry_resource_id"],
            registry_revision=row["registry_revision"],
            registry_relation_id=row["registry_relation_id"])
