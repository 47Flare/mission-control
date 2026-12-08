"""Least-privilege Linux SFTP agent and mTLS transport.

The daemon never creates Unix users, edits sshd configuration, changes site
ownership, or accepts paths/commands from callers. An operator provisions
fixed SFTP-only Unix slots and a matching OpenSSH policy before enabling it.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import stat
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Mapping
from urllib.parse import parse_qs, quote, urlsplit

from .contracts import AgentResult
from .keys import validate_ed25519_public_key


_ACCESS_ID = re.compile(r"[a-f0-9]{32}\Z")
_OPERATION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
_SERVER_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}\Z")
_HOSTING_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_SFTP_USER = re.compile(r"sftp_[a-z0-9]{8,27}\Z")
_MAX_BODY = 16384


class AgentError(RuntimeError):
    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code, self.status = code, status


@dataclass(frozen=True)
class HostingProfile:
    hosting_id: str
    jail_root: str
    site_group: str
    slots: tuple[str, ...]


class AuthorizedKeyFiles:
    """Atomically manages public-key files in one operator-prepared directory."""

    def __init__(self, directory: str | os.PathLike[str], *, validate_permissions=True):
        self.directory = Path(directory)
        if (not self.directory.is_absolute() or self.directory.is_symlink()
                or not self.directory.is_dir()):
            raise ValueError("authorized_keys_directory_invalid")
        if os.name != "nt" and validate_permissions:
            metadata = self.directory.stat()
            if (metadata.st_uid != os.geteuid()
                    or stat.S_IMODE(metadata.st_mode) & 0o027 != 0
                    or not stat.S_IMODE(metadata.st_mode) & stat.S_ISGID):
                raise ValueError("authorized_keys_directory_permissions_invalid")

    @staticmethod
    def _filename(username):
        if not isinstance(username, str) or not _SFTP_USER.fullmatch(username):
            raise AgentError("username_invalid")
        return username

    def write(self, username: str, public_key: str):
        filename = self._filename(username)
        canonical, _ = validate_ed25519_public_key(public_key)
        key_fields = canonical.split()
        line = f"restrict {key_fields[0]} {key_fields[1]} sftp-access-{username}\n".encode("ascii")
        if os.name == "nt":
            target = self.directory / filename
            if target.is_symlink():
                raise AgentError("authorized_keys_target_invalid", 503)
            temp = self.directory / (".pending-" + secrets.token_hex(16))
            try:
                with open(temp, "xb") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temp, target)
            finally:
                temp.unlink(missing_ok=True)
            return

        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory_fd = os.open(self.directory, flags)
        temporary = ".pending-" + secrets.token_hex(16)
        try:
            temp_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                              | getattr(os, "O_NOFOLLOW", 0), 0o640, dir_fd=directory_fd)
            try:
                os.fchmod(temp_fd, 0o640)
                with os.fdopen(temp_fd, "wb", closefd=False) as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(temp_fd)
            try:
                target_stat = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
                if not stat.S_ISREG(target_stat.st_mode) or target_stat.st_nlink != 1:
                    raise AgentError("authorized_keys_target_invalid", 503)
            except FileNotFoundError:
                pass
            os.replace(temporary, filename, src_dir_fd=directory_fd,
                       dst_dir_fd=directory_fd)
            os.fsync(directory_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            os.close(directory_fd)

    def remove(self, username: str):
        filename = self._filename(username)
        if os.name == "nt":
            target = self.directory / filename
            if target.is_symlink():
                raise AgentError("authorized_keys_target_invalid", 503)
            target.unlink(missing_ok=True)
            return
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory_fd = os.open(self.directory, flags)
        try:
            try:
                metadata = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise AgentError("authorized_keys_target_invalid", 503)
            os.unlink(filename, dir_fd=directory_fd)
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)


class OpenSSHPolicyProbe:
    """Read-only `sshd -T` verification for every pre-provisioned account."""

    def __init__(self, config_path: str, *, authorized_keys_command: str,
                 key_directory: str, authorized_keys_user: str,
                 executable: str = "/usr/sbin/sshd", fixed_command=None,
                 verified_output_file=None):
        path = Path(config_path)
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            raise ValueError("sshd_config_invalid")
        if os.name != "nt" and path.stat().st_uid != 0:
            raise ValueError("sshd_config_must_be_root_owned")
        helper = Path(authorized_keys_command)
        for candidate in (authorized_keys_command, key_directory):
            if (not isinstance(candidate, str) or not os.path.isabs(candidate)
                    or any(char.isspace() for char in candidate)):
                raise ValueError("authorized_keys_command_invalid")
        if (not helper.is_file() or helper.is_symlink()
                or os.name != "nt" and (helper.stat().st_uid != 0
                    or stat.S_IMODE(helper.stat().st_mode) & 0o022
                    or not helper.stat().st_mode & 0o111)):
            raise ValueError("authorized_keys_helper_permissions_invalid")
        if (not isinstance(authorized_keys_user, str)
                or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", authorized_keys_user)):
            raise ValueError("authorized_keys_user_invalid")
        self.config_path, self.executable = str(path), executable
        self.expected_command = (authorized_keys_command + " " + key_directory + " %u").lower()
        self.expected_user = authorized_keys_user.lower()
        self.verified_output_file = None
        if verified_output_file is not None:
            verified = Path(verified_output_file)
            if not verified.is_absolute() or verified.is_symlink():
                raise ValueError("sshd_verified_output_invalid")
            self.verified_output_file = verified
        if fixed_command is not None:
            fixed_command = tuple(fixed_command)
            if (not fixed_command or any(not isinstance(item, str) or not item
                    or "\x00" in item for item in fixed_command)
                    or not os.path.isabs(fixed_command[0])):
                raise ValueError("sshd_policy_probe_command_invalid")
        self.fixed_command = fixed_command

    def __call__(self, username: str, jail_root: str) -> bool:
        try:
            if self.verified_output_file is not None:
                marker = self.verified_output_file
                metadata = marker.lstat()
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                        or os.name != "nt" and (
                            stat.S_IMODE(metadata.st_mode) & 0o022
                            or not stat.S_IMODE(metadata.st_mode) & stat.S_IROTH
                            or metadata.st_uid != 0)):
                    return False
                lines = marker.read_text(encoding="utf-8").splitlines()
                expected = "# sshd-config-sha256=" + hashlib.sha256(
                    Path(self.config_path).read_bytes()).hexdigest()
                if not lines or lines[0] != expected:
                    return False
                output = "\n".join(lines[1:])
                returncode = 0
            else:
                command = (list(self.fixed_command) if self.fixed_command is not None
                    else [self.executable, "-T", "-f", self.config_path, "-C",
                          f"user={username},host=localhost,addr=127.0.0.1"])
                completed = subprocess.run(
                    command,
                    check=False, capture_output=True, text=True, timeout=4,
                    stdin=subprocess.DEVNULL, shell=False,
                    env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
                output, returncode = completed.stdout, completed.returncode
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            return False
        if returncode != 0:
            return False
        values = {}
        for line in output.splitlines():
            key, _, value = line.partition(" ")
            values[key.lower()] = value.strip().lower()
        force = values.get("forcecommand", "")
        chroot = values.get("chrootdirectory", "")
        return (force.startswith("internal-sftp")
            and "-d /site" in force
            and "-u 0007" in force
            and "-p setstat,fsetstat,symlink,hardlink" in force
            and chroot in ("%h", jail_root.lower())
            and values.get("pubkeyauthentication") == "yes"
            and values.get("authenticationmethods", "any") in ("any", "publickey")
            and values.get("pubkeyacceptedalgorithms", "").find("ssh-ed25519") >= 0
            and values.get("authorizedkeysfile") == "none"
            and values.get("authorizedkeyscommanduser") == self.expected_user
            and values.get("authorizedkeyscommand") == self.expected_command
            and values.get("strictmodes") == "yes"
            and values.get("disableforwarding") == "yes"
            and values.get("passwordauthentication") == "no"
            and values.get("kbdinteractiveauthentication") == "no"
            and values.get("challengeresponseauthentication", "no") == "no"
            and values.get("hostbasedauthentication") == "no"
            and values.get("permituserenvironment") == "no"
            and values.get("permituserrc") == "no"
            and values.get("allowtcpforwarding") == "no"
            and values.get("allowagentforwarding") == "no"
            and values.get("allowstreamlocalforwarding") == "no"
            and values.get("x11forwarding") == "no"
            and values.get("permittunnel") == "no"
            and values.get("permittty") == "no"
            and username in values.get("allowusers", "").split())


class SftpLinuxAgent:
    """Idempotent local executor behind an authenticated HTTP transport."""

    VERSION = "1.0.0"

    def __init__(self, server_id: str, state_path: str | os.PathLike[str],
                 key_files: AuthorizedKeyFiles,
                 hostings: Mapping[str, HostingProfile], *, policy_probe=None,
                 require_unprivileged=True, initialize=False):
        if not isinstance(server_id, str) or not _SERVER_ID.fullmatch(server_id):
            raise ValueError("server_id_invalid")
        if require_unprivileged and os.name != "nt" and os.geteuid() == 0:
            raise ValueError("agent_must_not_run_as_root")
        path = Path(state_path)
        if not path.is_absolute() or path.is_symlink() or not path.parent.is_dir():
            raise ValueError("agent_state_path_invalid")
        if os.name != "nt":
            if (path.parent.stat().st_uid != os.geteuid()
                    or stat.S_IMODE(path.parent.stat().st_mode) & 0o077):
                raise ValueError("agent_state_directory_permissions_invalid")
            if path.exists() and stat.S_IMODE(path.stat().st_mode) & 0o077:
                raise ValueError("agent_state_permissions_invalid")
        if not isinstance(hostings, Mapping) or not hostings:
            raise ValueError("hosting_inventory_required")
        normalized = {}
        slots = set()
        for ref, profile in hostings.items():
            if (not isinstance(ref, str) or not _HOSTING_REF.fullmatch(ref)
                    or not isinstance(profile, HostingProfile)
                    or not isinstance(profile.hosting_id, str) or not profile.hosting_id
                    or not isinstance(profile.jail_root, str)
                    or not Path(profile.jail_root).is_absolute()
                    or not isinstance(profile.site_group, str) or not profile.site_group
                    or not isinstance(profile.slots, tuple) or not profile.slots):
                raise ValueError("hosting_inventory_invalid")
            if any(not isinstance(name, str) or not _SFTP_USER.fullmatch(name)
                   or name in slots for name in profile.slots):
                raise ValueError("hosting_slots_invalid")
            slots.update(profile.slots)
            normalized[ref] = profile
        if os.name != "nt":
            jail_roots = [os.path.normcase(os.path.realpath(item.jail_root))
                          for item in normalized.values()]
            if len(jail_roots) != len(set(jail_roots)):
                raise ValueError("hosting_jails_must_be_distinct")
        self.server_id, self.path, self.key_files = server_id, path, key_files
        self.hostings = dict(normalized)
        self.policy_probe = policy_probe
        self._lock = threading.RLock()
        if initialize:
            self.initialize_schema()

    def initialize_schema(self):
        connection = self._connect(create=True)
        try:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS agent_accesses (
                    access_id TEXT PRIMARY KEY,
                    hosting_ref TEXT NOT NULL,
                    username TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','active','revoked')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE INDEX IF NOT EXISTS agent_access_hosting
                    ON agent_accesses(hosting_ref,status,username);
                CREATE TABLE IF NOT EXISTS agent_operations (
                    operation_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    access_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','applied')),
                    response_json TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS agent_one_pending_access
                    ON agent_operations(access_id) WHERE status='pending';
                CREATE TABLE IF NOT EXISTS agent_schema (version INTEGER PRIMARY KEY);
                INSERT OR IGNORE INTO agent_schema(version) VALUES (1);
            """)
        finally:
            connection.close()
        if os.name != "nt":
            os.chmod(self.path, 0o600)

    def capabilities(self, server_id: str):
        ready = (server_id == self.server_id and self.policy_probe is not None
                 and all(self._profile_policy(profile) for profile in self.hostings.values()))
        return {"public_key_auth_only": ready, "restricted_sftp": ready,
            "internal_sftp": ready, "chroot": ready, "force_command": ready,
            "shell": False, "password_auth": False, "port_forwarding": False,
            "operations": (["create_access", "revoke_access", "replace_key"] if ready else [])}

    def status(self, server_id: str):
        if server_id != self.server_id:
            raise AgentError("server_not_authorized", 403)
        return {"reachable": True, "version": self.VERSION,
                "security_policy_ready": bool(self.capabilities(server_id)["restricted_sftp"])}

    def get_operation(self, server_id: str, operation_id: str, action: str,
                      access_id: str):
        """Read one durable operation result, bound to its expected mutation."""
        self._require_server(server_id)
        if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
            raise AgentError("operation_id_invalid")
        if action != "create" or not isinstance(access_id, str) or not _ACCESS_ID.fullmatch(access_id):
            raise AgentError("operation_query_invalid")
        with self._connection() as db:
            row = db.execute("""SELECT action,access_id,status,response_json
                FROM agent_operations WHERE operation_id=?""", (operation_id,)).fetchone()
        if row is None:
            raise AgentError("operation_not_found", 404)
        if row["action"] != action or row["access_id"] != access_id:
            raise AgentError("operation_binding_conflict", 409)
        if row["status"] == "pending":
            return AgentResult(operation_id, "pending")
        try:
            response = json.loads(row["response_json"])
        except (TypeError, ValueError):
            raise AgentError("operation_result_invalid", 503) from None
        if (not isinstance(response, dict)
                or set(response) != {"operation_id", "status", "username"}
                or response.get("operation_id") != operation_id
                or response.get("status") != "applied"
                or not isinstance(response.get("username"), str)
                or not _SFTP_USER.fullmatch(response["username"])):
            raise AgentError("operation_result_invalid", 503)
        return AgentResult(operation_id, "applied", username=response["username"])

    def create_access(self, server_id: str, administrative_ref: str,
                      access_id: str, operation_id: str, public_key: str):
        with self._lock:
            return self._create_access(server_id, administrative_ref, access_id,
                                       operation_id, public_key)

    def _create_access(self, server_id: str, administrative_ref: str,
                       access_id: str, operation_id: str, public_key: str):
        self._require_server(server_id)
        profile = self._profile(administrative_ref)
        if not isinstance(access_id, str) or not _ACCESS_ID.fullmatch(access_id):
            raise AgentError("access_id_invalid")
        if not self._profile_policy(profile):
            raise AgentError("security_policy_unavailable", 503)
        canonical, fingerprint = self._key(public_key)
        payload = {"administrative_ref": administrative_ref,
                   "access_id": access_id, "public_key": canonical}
        record, existing = self._reserve("create", access_id, operation_id, payload,
            lambda db: self._reserve_create(db, administrative_ref, profile,
                                            access_id, canonical, fingerprint))
        if existing:
            return self._result(existing)
        self.key_files.write(record["username"], canonical)
        return self._complete(operation_id, lambda db: db.execute(
            "UPDATE agent_accesses SET status='active' WHERE access_id=? AND status='pending'",
            (access_id,)), {"operation_id": operation_id, "status": "applied",
                             "username": record["username"]})

    def revoke_access(self, server_id: str, access_id: str, operation_id: str):
        with self._lock:
            return self._revoke_access(server_id, access_id, operation_id)

    def _revoke_access(self, server_id: str, access_id: str, operation_id: str):
        self._require_server(server_id)
        if not isinstance(access_id, str) or not _ACCESS_ID.fullmatch(access_id):
            raise AgentError("access_id_invalid")
        row, existing = self._reserve("revoke", access_id, operation_id, {},
            lambda db: self._reserve_access(db, access_id, "revoke"))
        if existing:
            return self._result(existing)
        self.key_files.remove(row["username"])
        return self._complete(operation_id, lambda db: db.execute(
            "UPDATE agent_accesses SET status='revoked' WHERE access_id=?",
            (access_id,)), {"operation_id": operation_id, "status": "applied"})

    def replace_key(self, server_id: str, access_id: str,
                    operation_id: str, public_key: str):
        with self._lock:
            return self._replace_key(server_id, access_id, operation_id, public_key)

    def _replace_key(self, server_id: str, access_id: str,
                     operation_id: str, public_key: str):
        self._require_server(server_id)
        if not isinstance(access_id, str) or not _ACCESS_ID.fullmatch(access_id):
            raise AgentError("access_id_invalid")
        current = self._stored_access(access_id)
        profile = self._profile(current["hosting_ref"])
        if not self._profile_policy(profile):
            raise AgentError("security_policy_unavailable", 503)
        canonical, fingerprint = self._key(public_key)
        row, existing = self._reserve("replace", access_id, operation_id,
            {"public_key": canonical}, lambda db: self._reserve_access(
                db, access_id, "replace", canonical, fingerprint))
        if existing:
            return self._result(existing)
        self.key_files.write(row["username"], canonical)
        return self._complete(operation_id, lambda db: db.execute(
            "UPDATE agent_accesses SET public_key=?,fingerprint=?,status='active' WHERE access_id=?",
            (canonical, fingerprint, access_id)),
            {"operation_id": operation_id, "status": "applied"})

    def list_accesses(self, server_id: str, administrative_ref: str):
        self._require_server(server_id)
        self._profile(administrative_ref)
        with self._connection() as db:
            rows = db.execute("SELECT access_id,username,fingerprint,status,created_at "
                "FROM agent_accesses WHERE hosting_ref=? AND status='active' "
                "ORDER BY created_at,access_id LIMIT 100",
                (administrative_ref,)).fetchall()
        return tuple(dict(row) for row in rows)

    def _stored_access(self, access_id):
        with self._connection() as db:
            row = db.execute("SELECT * FROM agent_accesses WHERE access_id=?",
                             (access_id,)).fetchone()
        if row is None or row["status"] != "active":
            raise AgentError("access_unavailable", 404)
        return dict(row)

    def _reserve(self, action, access_id, operation_id, payload, reserve):
        if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
            raise AgentError("operation_id_invalid")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        payload_hash = hashlib.sha256((action + "\0" + access_id + "\0" + encoded).encode()).hexdigest()
        with self._lock, self._transaction() as db:
            existing = db.execute("SELECT * FROM agent_operations WHERE operation_id=?",
                                  (operation_id,)).fetchone()
            if existing:
                if (existing["action"] != action or existing["access_id"] != access_id
                        or existing["payload_hash"] != payload_hash):
                    raise AgentError("operation_id_payload_conflict", 409)
                if existing["status"] == "applied":
                    return None, existing["response_json"]
                row = db.execute("SELECT * FROM agent_accesses WHERE access_id=?",
                                 (access_id,)).fetchone()
                if row is None:
                    raise AgentError("operation_state_unavailable", 503)
                return dict(row), None
            pending = db.execute("SELECT 1 FROM agent_operations WHERE access_id=? "
                "AND status='pending' LIMIT 1", (access_id,)).fetchone()
            if pending:
                raise AgentError("access_operation_pending", 409)
            response = reserve(db)
            db.execute("INSERT INTO agent_operations(operation_id,action,access_id,payload_hash,status,response_json) "
                "VALUES(?,?,?,?,'pending',?)", (operation_id, action, access_id,
                    payload_hash, json.dumps(response, sort_keys=True, separators=(",", ":"))))
            row = db.execute("SELECT * FROM agent_accesses WHERE access_id=?",
                             (access_id,)).fetchone()
            return dict(row) if row else None, None

    def _reserve_create(self, db, hosting_ref, profile, access_id, public_key, fingerprint):
        existing = db.execute("SELECT status FROM agent_accesses WHERE access_id=?",
                              (access_id,)).fetchone()
        if existing:
            raise AgentError("access_id_already_used", 409)
        busy = {row[0] for row in db.execute("SELECT username FROM agent_accesses "
            "WHERE hosting_ref=? AND status IN ('pending','active')", (hosting_ref,))}
        username = next((slot for slot in profile.slots if slot not in busy), None)
        if username is None:
            raise AgentError("hosting_access_capacity_reached", 409)
        db.execute("INSERT INTO agent_accesses(access_id,hosting_ref,username,public_key,fingerprint,status) "
            "VALUES(?,?,?,?,?,'pending')", (access_id, hosting_ref, username,
                public_key, fingerprint))
        return {"operation_id": "", "status": "applied", "username": username}

    @staticmethod
    def _reserve_access(db, access_id, action, public_key=None, fingerprint=None):
        row = db.execute("SELECT * FROM agent_accesses WHERE access_id=?",
                         (access_id,)).fetchone()
        if row is None or row["status"] != "active":
            raise AgentError("access_unavailable", 404)
        return {"operation_id": "", "status": "applied",
                **({"username": row["username"]} if action == "revoke" else {})}

    def _complete(self, operation_id, mutation, result):
        result_json = json.dumps(result, sort_keys=True, separators=(",", ":"))
        with self._lock, self._transaction() as db:
            operation = db.execute("SELECT status FROM agent_operations WHERE operation_id=?",
                                   (operation_id,)).fetchone()
            if operation is None:
                raise AgentError("operation_state_unavailable", 503)
            if operation["status"] == "applied":
                saved = db.execute("SELECT response_json FROM agent_operations WHERE operation_id=?",
                                   (operation_id,)).fetchone()[0]
                return self._result(saved)
            mutation(db)
            db.execute("UPDATE agent_operations SET status='applied',response_json=? WHERE operation_id=?",
                       (result_json, operation_id))
        return AgentResult(**result)

    @staticmethod
    def _result(value):
        if isinstance(value, str):
            value = json.loads(value)
        return AgentResult(**value)

    def _profile_policy(self, profile):
        if self.policy_probe is None:
            return False
        if not all(self.policy_probe(username, profile.jail_root) for username in profile.slots):
            return False
        if os.name == "nt":
            return True
        try:
            import grp
            import pwd
            site_path = Path(profile.jail_root) / "site"
            site_lstat = site_path.lstat()
            if stat.S_ISLNK(site_lstat.st_mode):
                return False
            site = site_path.resolve(strict=True)
            jail = Path(profile.jail_root).resolve(strict=True)
            if os.path.commonpath((str(jail), str(site))) != str(jail) or not site.is_dir():
                return False
            cursor = jail
            while True:
                metadata = cursor.lstat()
                if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) & 0o022:
                    return False
                if cursor.parent == cursor:
                    break
                cursor = cursor.parent
            group_id = grp.getgrnam(profile.site_group).gr_gid
            site_metadata = site.stat()
            if stat.S_IMODE(site_metadata.st_mode) & 0o022:
                return False
            for username in profile.slots:
                user = pwd.getpwnam(username)
                if (user.pw_shell.rsplit("/", 1)[-1] != "nologin"
                        or user.pw_uid == 0 or user.pw_gid == 0):
                    return False
                if username == "sftp_demo6e2e":
                    # demo_demo6 stays locked for other services. The demo6
                    # DEV slot is a dedicated nologin SSH identity sharing the
                    # site's existing UID/GID, so PHP-FPM ownership and webroot
                    # modes remain unchanged. The separate SFTP daemon's own
                    # AllowUsers/Match/Chroot policy constrains this identity.
                    site_owner_uid = pwd.getpwnam("demo_demo6").pw_uid
                    if (profile.hosting_id != "demo6"
                            or str(jail) != "/srv/47flare-sftp-demo6"
                            or profile.slots != ("sftp_demo6e2e",)
                            or profile.site_group != "www-data"
                            or user.pw_uid != site_owner_uid
                            or site_metadata.st_uid != site_owner_uid
                            or not stat.S_IMODE(site_metadata.st_mode) & stat.S_IWUSR
                            or not stat.S_IMODE(site_metadata.st_mode) & stat.S_IXUSR
                            or group_id in os.getgrouplist(username, user.pw_gid)):
                        return False
                elif (site_metadata.st_uid != 0
                        or os.path.realpath(user.pw_dir) != str(jail)
                        or group_id not in os.getgrouplist(username, user.pw_gid)):
                    return False
            return True
        except (ImportError, KeyError, OSError, ValueError):
            return False

    def _profile(self, administrative_ref):
        if not isinstance(administrative_ref, str) or not _HOSTING_REF.fullmatch(administrative_ref):
            raise AgentError("hosting_unavailable", 404)
        profile = self.hostings.get(administrative_ref)
        if profile is None:
            raise AgentError("hosting_unavailable", 404)
        return profile

    def _require_server(self, server_id):
        if server_id != self.server_id:
            raise AgentError("server_not_authorized", 403)

    @staticmethod
    def _key(public_key):
        try:
            return validate_ed25519_public_key(public_key)
        except ValueError as exc:
            raise AgentError("public_key_invalid") from exc

    def _connect(self, create=False):
        if not self.path.exists() and not create:
            raise AgentError("agent_state_unavailable", 503)
        db = sqlite3.connect(str(self.path), timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=15000")
        return db

    class _Tx:
        def __init__(self, owner): self.owner, self.db = owner, None
        def __enter__(self):
            self.db = self.owner._connect()
            self.db.execute("BEGIN IMMEDIATE")
            return self.db
        def __exit__(self, kind, value, traceback):
            try:
                self.db.rollback() if kind else self.db.commit()
            finally:
                self.db.close()

    class _Conn:
        def __init__(self, owner): self.owner, self.db = owner, None
        def __enter__(self): self.db = self.owner._connect(); return self.db
        def __exit__(self, *_): self.db.close()

    def _transaction(self): return self._Tx(self)
    def _connection(self): return self._Conn(self)


class SftpAgentHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, agent: SftpLinuxAgent, *, certificate, private_key,
                 client_ca, allowed_client_fingerprints):
        fingerprints = frozenset(value.lower().replace(":", "")
            for value in allowed_client_fingerprints)
        if not fingerprints or any(not re.fullmatch(r"[0-9a-f]{64}", item)
                                   for item in fingerprints):
            raise ValueError("client_certificate_allowlist_invalid")
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=client_ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(certificate, private_key)
        self.agent, self.allowed_client_fingerprints = agent, fingerprints
        super().__init__(address, _AgentRequestHandler)
        self.socket = context.wrap_socket(self.socket, server_side=True)


class _AgentRequestHandler(BaseHTTPRequestHandler):
    server: SftpAgentHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, _format, *_args):
        return

    def _authorized(self):
        certificate = self.connection.getpeercert(binary_form=True)
        return bool(certificate and hashlib.sha256(certificate).hexdigest()
                    in self.server.allowed_client_fingerprints)

    def _respond(self, status, data):
        body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _query(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, strict_parsing=True)
        return parsed.path, query

    def _body(self):
        length = self.headers.get("Content-Length")
        if not length or not length.isdecimal() or int(length) > _MAX_BODY:
            raise AgentError("request_size_invalid", 413)
        raw = self.rfile.read(int(length))
        try:
            value = json.loads(raw, object_pairs_hook=self._unique_pairs)
        except (ValueError, UnicodeDecodeError) as exc:
            raise AgentError("request_json_invalid") from exc
        if not isinstance(value, dict):
            raise AgentError("request_json_invalid")
        return value

    @staticmethod
    def _unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result

    def do_GET(self):
        if not self._authorized():
            self._respond(403, {"error": "client_certificate_denied"})
            return
        try:
            path, query = self._query()
            server_id = query.get("server_id", [None])[0]
            if path == "/v1/capabilities":
                if set(query) != {"server_id"}:
                    raise AgentError("request_invalid")
                self._respond(200, self.server.agent.capabilities(server_id))
            elif path == "/v1/status":
                if set(query) != {"server_id"}:
                    raise AgentError("request_invalid")
                self._respond(200, self.server.agent.status(server_id))
            elif path == "/v1/accesses":
                if set(query) != {"server_id", "administrative_ref"}:
                    raise AgentError("request_invalid")
                accesses = self.server.agent.list_accesses(server_id,
                    query.get("administrative_ref", [None])[0])
                self._respond(200, {"accesses": accesses})
            elif path == "/v1/operations":
                if (set(query) != {"server_id", "operation_id", "action", "access_id"}
                        or any(len(values) != 1 for values in query.values())):
                    raise AgentError("request_invalid")
                result = self.server.agent.get_operation(server_id,
                    query.get("operation_id", [None])[0],
                    query.get("action", [None])[0],
                    query.get("access_id", [None])[0])
                self._respond(200, {"operation_id": result.operation_id,
                    "status": result.status, "username": result.username})
            else:
                self._respond(404, {"error": "not_found"})
        except AgentError as exc:
            self._respond(exc.status, {"error": exc.code})
        except Exception:
            self._respond(503, {"error": "agent_unavailable"})

    def do_POST(self):
        if not self._authorized():
            self._respond(403, {"error": "client_certificate_denied"})
            return
        try:
            path = urlsplit(self.path).path
            data = self._body()
            if path == "/v1/accesses/create" and set(data) == {
                    "server_id", "administrative_ref", "access_id", "operation_id", "public_key"}:
                result = self.server.agent.create_access(data["server_id"],
                    data["administrative_ref"], data["access_id"],
                    data["operation_id"], data["public_key"])
            elif path == "/v1/accesses/revoke" and set(data) == {
                    "server_id", "access_id", "operation_id"}:
                result = self.server.agent.revoke_access(data["server_id"],
                    data["access_id"], data["operation_id"])
            elif path == "/v1/accesses/replace-key" and set(data) == {
                    "server_id", "access_id", "operation_id", "public_key"}:
                result = self.server.agent.replace_key(data["server_id"],
                    data["access_id"], data["operation_id"], data["public_key"])
            else:
                raise AgentError("operation_not_supported", 404)
            self._respond(200, {"operation_id": result.operation_id,
                "status": result.status, "username": result.username})
        except AgentError as exc:
            self._respond(exc.status, {"error": exc.code})
        except Exception:
            self._respond(503, {"error": "agent_unavailable"})
