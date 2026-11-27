"""Backup-specific hosting agent. Linux deployment; no shell or caller paths.

The request contains only Resource Registry IDs. This process resolves every
ID from a root-owned local map before it opens content or starts mariadb-dump.
"""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import argparse
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import selectors
import shutil
import sqlite3
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import zipfile

_ID = re.compile(r"[A-Za-z0-9_-]{1,96}\Z")
_MAX_REQUEST = 16 * 1024
_CHUNK = 64 * 1024
_MAX_FILES = 5000
_MAX_FILE_BYTES = 512 * 1024 * 1024
_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_SENSITIVE_NAMES = {".env", ".htpasswd", "wp-config.php", "configuration.php",
                    "settings.php", "auth.json", "id_rsa", "id_ed25519"}
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".sql", ".bak", ".zip",
                       ".tar", ".gz", ".sqlite", ".sqlite3")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def canonical_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("ascii")


class ExecutorError(RuntimeError):
    pass


class ReplayStore:
    """Durable nonce store private to this executor installation."""
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_private_dir(self.path.parent)
        if self.path.is_symlink():
            raise ExecutorError("nonce_store_invalid")
        db = sqlite3.connect(self.path)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS used_nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
            db.commit()
        finally:
            db.close()
        if os.name != "nt":
            self.path.chmod(0o600)
        self._lock = threading.Lock()

    @staticmethod
    def _check_private_dir(path: Path):
        if path.is_symlink() or not path.is_dir():
            raise ExecutorError("nonce_store_invalid")
        if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise ExecutorError("nonce_store_permissions_invalid")

    def claim(self, nonce: str, expiry: int, *, now: int) -> bool:
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}", nonce):
            return False
        with self._lock:
            db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM used_nonces WHERE expires < ?", (now,))
                try:
                    db.execute("INSERT INTO used_nonces VALUES(?,?)", (nonce, expiry))
                except sqlite3.IntegrityError:
                    db.rollback()
                    return False
                db.commit()
                return True
            finally:
                db.close()


def _sensitive(relative: str) -> bool:
    parts = PurePosixPath(relative).parts
    if any(part in (".", "..") or part.startswith(".") for part in parts):
        return True
    name = parts[-1].lower()
    return name in _SENSITIVE_NAMES or name.endswith(_SENSITIVE_SUFFIXES)


def _open_dir_chain(root_fd: int, relative: str) -> int:
    fd = os.dup(root_fd)
    try:
        for part in PurePosixPath(relative).parts:
            if part in ("", ".", "..") or "/" in part or "\\" in part:
                raise ExecutorError("site_mapping_invalid")
            child = os.open(part, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except Exception:
        os.close(fd)
        raise


class BackupExecutor:
    """Single-host executor configured from trusted local files only.

    ``config`` shape: ``sites[registry_id] = {path, databases:{db_id:{name,
    credentials_file}}}``. ``path`` is a relative directory below ``sites_root``;
    credential files are relative to ``credentials_root``. Request data cannot
    choose either path, a schema name, or an executable.
    """
    def __init__(self, *, config: dict, hmac_key: bytes, state_dir: str | Path,
                 dump_runner=None, now=None):
        if not isinstance(hmac_key, bytes) or len(hmac_key) < 32:
            raise ExecutorError("executor_key_invalid")
        self.key = hmac_key
        self.now = now or (lambda: int(time.time()))
        self.dump_runner = dump_runner or self._run_mariadb_dump
        self.sites_root = self._trusted_site_root(config.get("sites_root"))
        self.credentials_root = self._trusted_root(config.get("credentials_root"))
        self.dump_program = "/usr/bin/mariadb-dump"
        self.sites = self._validate_sites(config.get("sites"))
        private_tmp = Path(state_dir).absolute()
        private_tmp.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_private_dir(private_tmp)
        self.state_dir = private_tmp
        self.nonces = ReplayStore(private_tmp / "nonces.sqlite3")
        self.capacity = threading.BoundedSemaphore(2)
        self._job_state = threading.local()

    @staticmethod
    def _trusted_root(value):
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise ExecutorError("executor_root_invalid")
        path = Path(value)
        if path.is_symlink() or not path.is_dir():
            raise ExecutorError("executor_root_invalid")
        BackupExecutor._check_private_dir(path)
        return path

    @staticmethod
    def _trusted_site_root(value):
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise ExecutorError("executor_root_invalid")
        path = Path(value)
        if path.is_symlink() or not path.is_dir():
            raise ExecutorError("executor_root_invalid")
        if os.name != "nt":
            info = path.stat()
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
                raise ExecutorError("executor_root_permissions_invalid")
        return path

    @staticmethod
    def _check_private_dir(path: Path):
        if path.is_symlink() or not path.is_dir():
            raise ExecutorError("executor_directory_invalid")
        if os.name != "nt":
            info = path.stat()
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ExecutorError("executor_directory_permissions_invalid")

    def _validate_sites(self, sites):
        if not isinstance(sites, dict) or not sites or len(sites) > 10000:
            raise ExecutorError("executor_site_map_invalid")
        normalized = {}
        for site_id, item in sites.items():
            if (not isinstance(site_id, str) or not _ID.fullmatch(site_id)
                    or not isinstance(item, dict) or set(item) != {"path", "databases"}):
                raise ExecutorError("executor_site_map_invalid")
            rel = item["path"]
            if not isinstance(rel, str) or not rel or "\\" in rel or Path(rel).is_absolute():
                raise ExecutorError("executor_site_map_invalid")
            parts = PurePosixPath(rel).parts
            if not parts or any(p in ("", ".", "..") for p in parts):
                raise ExecutorError("executor_site_map_invalid")
            databases = item["databases"]
            if not isinstance(databases, dict) or len(databases) > 32:
                raise ExecutorError("executor_site_map_invalid")
            db_map = {}
            for resource_id, db in databases.items():
                if (not isinstance(resource_id, str) or not _ID.fullmatch(resource_id)
                        or not isinstance(db, dict) or set(db) != {"name", "credentials_file"}
                        or not isinstance(db.get("name"), str)
                        or not re.fullmatch(r"[A-Za-z0-9_]{1,64}", db["name"])):
                    raise ExecutorError("executor_database_map_invalid")
                credential_rel = db["credentials_file"]
                if (not isinstance(credential_rel, str) or not credential_rel
                        or "\\" in credential_rel or Path(credential_rel).is_absolute()
                        or any(p in ("", ".", "..") for p in PurePosixPath(credential_rel).parts)):
                    raise ExecutorError("executor_database_map_invalid")
                self._check_credential_file(credential_rel)
                db_map[resource_id] = {"name": db["name"], "credentials_file": credential_rel}
            normalized[site_id] = {"path": rel, "databases": db_map}
        return normalized

    def _check_credential_file(self, relative):
        path = self.credentials_root.joinpath(*PurePosixPath(relative).parts)
        current = self.credentials_root
        for part in PurePosixPath(relative).parts:
            current = current / part
            if current.is_symlink():
                raise ExecutorError("executor_credentials_invalid")
        info = path.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or os.name != "nt" and (info.st_uid != os.geteuid()
                                        or stat.S_IMODE(info.st_mode) & 0o077)):
            raise ExecutorError("executor_credentials_permissions_invalid")
        return path

    def verify_request(self, body: bytes, signature: str):
        if not isinstance(body, bytes) or len(body) > _MAX_REQUEST:
            raise ExecutorError("request_too_large")
        expected = hmac.new(self.key, body, hashlib.sha256).hexdigest()
        if not isinstance(signature, str) or not hmac.compare_digest(expected, signature):
            raise ExecutorError("request_authentication_failed")
        try:
            request = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExecutorError("request_invalid") from exc
        if (not isinstance(request, dict) or set(request) !=
                {"version", "nonce", "timestamp", "site_id", "database_ids"}
                or request["version"] != 1 or not isinstance(request["nonce"], str)
                or type(request["timestamp"]) is not int
                or abs(self.now() - request["timestamp"]) > 30
                or not isinstance(request["site_id"], str)
                or not _ID.fullmatch(request["site_id"])
                or not isinstance(request["database_ids"], list)
                or not 1 <= len(request["database_ids"]) <= 32
                or len(set(request["database_ids"])) != len(request["database_ids"])
                or any(not isinstance(item, str) or not _ID.fullmatch(item)
                       for item in request["database_ids"])):
            raise ExecutorError("request_invalid")
        if not self.nonces.claim(request["nonce"], request["timestamp"] + 60,
                                 now=self.now()):
            raise ExecutorError("request_replayed")
        return request

    def create_archive(self, request: dict) -> Path:
        site = self.sites.get(request["site_id"])
        if site is None or not set(request["database_ids"]).issubset(site["databases"]):
            raise ExecutorError("site_database_association_denied")
        if not self.capacity.acquire(blocking=False):
            raise ExecutorError("executor_busy")
        output_path = None
        self._job_state.deadline = time.monotonic() + 3600
        try:
            fd, raw_path = tempfile.mkstemp(prefix="backup-", suffix=".zip", dir=self.state_dir)
            os.fchmod(fd, 0o600) if os.name != "nt" else None
            output_path = Path(raw_path)
            total = 0
            with os.fdopen(fd, "w+b") as raw, zipfile.ZipFile(
                    raw, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6,
                    allowZip64=True) as archive:
                if os.name == "nt" or not hasattr(os, "supports_dir_fd") or os.open not in os.supports_dir_fd:
                    site_path = (self.sites_root / Path(*PurePosixPath(site["path"]).parts)).resolve(strict=True)
                    if not site_path.is_relative_to(self.sites_root.resolve(strict=True)):
                        raise ExecutorError("site_mapping_invalid")
                    total = self._add_site_files_portable(archive, site_path, total)
                else:
                    root_fd = os.open(self.sites_root, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)
                    try:
                        site_fd = _open_dir_chain(root_fd, site["path"])
                    finally:
                        os.close(root_fd)
                    try:
                        total = self._add_site_files(archive, site_fd, total)
                    finally:
                        os.close(site_fd)
                for db_id in request["database_ids"]:
                    database = site["databases"][db_id]
                    with archive.open("database/" + db_id + ".sql", "w") as target:
                        total += self.dump_runner(database, target, _MAX_TOTAL_BYTES - total)
                        if total > _MAX_TOTAL_BYTES:
                            raise ExecutorError("backup_total_limit")
                archive.fp.flush()
            if output_path.stat().st_size > 1024 * 1024 * 1024:
                raise ExecutorError("backup_archive_limit")
            return output_path
        except Exception:
            if output_path is not None:
                output_path.unlink(missing_ok=True)
            raise
        finally:
            self._job_state.deadline = None
            self.capacity.release()

    def _add_site_files(self, archive, site_fd, total):
        count = 0
        def walk(directory_fd, prefix=""):
            nonlocal total, count
            with os.scandir(directory_fd) as entries:
                for entry in entries:
                    name = entry.name
                    relative = f"{prefix}/{name}" if prefix else name
                    if (not name or name in (".", "..") or "/" in name or "\\" in name
                            or len(relative) > 1024 or _sensitive(relative)):
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(name, os.O_RDONLY | _DIRECTORY | _NOFOLLOW,
                                        dir_fd=directory_fd)
                        try:
                            if os.fstat(child).st_dev == os.fstat(site_fd).st_dev:
                                walk(child, relative)
                        finally:
                            os.close(child)
                        continue
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _MAX_FILE_BYTES:
                        continue
                    file_fd = os.open(name, os.O_RDONLY | _NOFOLLOW, dir_fd=directory_fd)
                    before = os.fstat(file_fd)
                    if not stat.S_ISREG(before.st_mode) or before.st_dev != info.st_dev or before.st_ino != info.st_ino:
                        os.close(file_fd)
                        raise ExecutorError("site_file_changed")
                    count += 1
                    if count > _MAX_FILES:
                        os.close(file_fd)
                        raise ExecutorError("backup_file_count_limit")
                    size = 0
                    with os.fdopen(file_fd, "rb") as source, archive.open("site/" + relative, "w") as target:
                        while True:
                            chunk = source.read(_CHUNK)
                            if not chunk:
                                break
                            size += len(chunk)
                            total += len(chunk)
                            if size > _MAX_FILE_BYTES or total > _MAX_TOTAL_BYTES:
                                raise ExecutorError("backup_size_limit")
                            target.write(chunk)
                        after = os.fstat(source.fileno())
                    if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                            or size != before.st_size):
                        raise ExecutorError("site_file_changed")
            return total
        return walk(site_fd)

    def _add_site_files_portable(self, archive, site_path, total):
        count = 0
        base = site_path.resolve(strict=True)
        for directory, dirs, filenames in os.walk(base, followlinks=False):
            directory_path = Path(directory)
            dirs[:] = [name for name in dirs if not (directory_path / name).is_symlink()
                       and not _sensitive((directory_path / name).relative_to(base).as_posix())]
            for name in filenames:
                path = directory_path / name
                relative = path.relative_to(base).as_posix()
                try:
                    info = path.lstat()
                except OSError:
                    continue
                if (_sensitive(relative) or not stat.S_ISREG(info.st_mode)
                        or getattr(info, "st_nlink", 1) != 1 or info.st_size > _MAX_FILE_BYTES):
                    continue
                resolved = path.resolve(strict=True)
                if not resolved.is_relative_to(base):
                    raise ExecutorError("site_path_escape")
                flags = os.O_RDONLY | _NOFOLLOW
                fd = os.open(path, flags)
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or before.st_ino != info.st_ino:
                    os.close(fd)
                    raise ExecutorError("site_file_changed")
                count += 1
                if count > _MAX_FILES:
                    os.close(fd)
                    raise ExecutorError("backup_file_count_limit")
                size = 0
                with os.fdopen(fd, "rb") as source, archive.open("site/" + relative, "w") as target:
                    while chunk := source.read(_CHUNK):
                        size += len(chunk)
                        total += len(chunk)
                        if size > _MAX_FILE_BYTES or total > _MAX_TOTAL_BYTES:
                            raise ExecutorError("backup_size_limit")
                        target.write(chunk)
                    after = os.fstat(source.fileno())
                if (before.st_ino, before.st_size, before.st_mtime_ns) != (
                        after.st_ino, after.st_size, after.st_mtime_ns) or size != before.st_size:
                    raise ExecutorError("site_file_changed")
        return total

    def _run_mariadb_dump(self, database, output, remaining_limit):
        if not Path(self.dump_program).is_file() or Path(self.dump_program).is_symlink():
            raise ExecutorError("mariadb_dump_unavailable")
        credentials = self._check_credential_file(database["credentials_file"])
        argv = [self.dump_program, "--defaults-extra-file=" + str(credentials),
                "--single-transaction", "--quick", "--skip-lock-tables", "--hex-blob",
                "--no-tablespaces", "--databases", database["name"]]
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, shell=False, close_fds=True)
        selector = selectors.DefaultSelector()
        os.set_blocking(process.stdout.fileno(), False)
        selector.register(process.stdout, selectors.EVENT_READ)
        overall_deadline = getattr(self._job_state, "deadline", None)
        count, deadline = 0, min(time.monotonic() + 300,
                                 overall_deadline or time.monotonic() + 3600)
        try:
            while True:
                if time.monotonic() > deadline:
                    process.kill()
                    raise ExecutorError("mariadb_dump_timeout")
                for _key, _mask in selector.select(timeout=0.25):
                    chunk = os.read(process.stdout.fileno(), _CHUNK)
                    if chunk:
                        count += len(chunk)
                        if count > min(_MAX_FILE_BYTES, remaining_limit):
                            process.kill()
                            raise ExecutorError("database_dump_limit")
                        output.write(chunk)
                if process.poll() is not None:
                    tail = os.read(process.stdout.fileno(), _CHUNK)
                    if tail:
                        count += len(tail)
                        if count > min(_MAX_FILE_BYTES, remaining_limit):
                            raise ExecutorError("database_dump_limit")
                        output.write(tail)
                    if process.poll() != 0:
                        raise ExecutorError("mariadb_dump_failed")
                    return count
        finally:
            selector.close()
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


class BackupAgentHandler(http.server.BaseHTTPRequestHandler):
    executor: BackupExecutor | None = None
    server_version = "47FlareBackupExecutor/1"
    sys_version = ""

    def log_message(self, _format, *_args):
        # Never log IDs, headers, payloads or paths.
        return

    def do_POST(self):
        if not isinstance(self.connection, ssl.SSLSocket):
            self.send_error(400, "TLS required")
            return
        if self.path != "/v1/backup" or self.headers.get("Transfer-Encoding"):
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= length <= _MAX_REQUEST:
                raise ExecutorError("request_invalid")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ExecutorError("request_invalid")
            request = self.executor.verify_request(body, self.headers.get("X-Backup-Signature", ""))
            archive = self.executor.create_archive(request)
            try:
                size = archive.stat().st_size
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(size))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                with archive.open("rb") as stream:
                    shutil.copyfileobj(stream, self.wfile, length=_CHUNK)
            finally:
                archive.unlink(missing_ok=True)
        except ExecutorError as exc:
            status = 429 if str(exc) == "executor_busy" else 403
            self.send_error(status, "backup request denied")
        except Exception:
            self.send_error(503, "backup executor unavailable")


class BackupAgentHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def serve(*, executor: BackupExecutor, host: str, port: int,
          server_cert: str, server_key: str):
    """Serve HTTPS; deployment must firewall the fixed port to Core only."""
    import ipaddress
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ExecutorError("executor_bind_invalid") from exc
    cert_path, key_path = Path(server_cert), Path(server_key)
    if (not address.is_private or address.is_unspecified or address.is_loopback
            or not 1024 <= port <= 65535 or cert_path.is_symlink() or key_path.is_symlink()
            or not cert_path.is_file() or not key_path.is_file()):
        raise ExecutorError("executor_bind_invalid")
    if os.name != "nt":
        key_info = key_path.stat()
        if key_info.st_uid != os.geteuid() or stat.S_IMODE(key_info.st_mode) & 0o077:
            raise ExecutorError("executor_tls_key_permissions_invalid")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_path), str(key_path))
    BackupAgentHandler.executor = executor
    server = BackupAgentHTTPServer((host, port), BackupAgentHandler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


def main(argv=None):
    """Load a root-owned 0600 JSON config and run the fixed HTTPS executor."""
    parser = argparse.ArgumentParser(prog="47flare-backup-executor")
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    config_path = Path(args.config)
    if config_path.is_symlink() or not config_path.is_file():
        raise SystemExit("executor config must be a regular private file")
    if os.name != "nt":
        info = config_path.stat()
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
            raise SystemExit("executor config must be root-owned mode 0600")
    try:
        payload = json.loads(config_path.read_text(encoding="utf-8"))
        required = {"hmac_key_hex", "state_dir", "sites_root", "credentials_root",
                    "sites", "listen_address", "listen_port", "tls_certificate", "tls_key"}
        if not isinstance(payload, dict) or set(payload) != required:
            raise ValueError
        executor = BackupExecutor(config={key: payload[key] for key in
            ("sites_root", "credentials_root", "sites")},
            hmac_key=bytes.fromhex(payload["hmac_key_hex"]), state_dir=payload["state_dir"])
        serve(executor=executor, host=payload["listen_address"],
              port=payload["listen_port"], server_cert=payload["tls_certificate"],
              server_key=payload["tls_key"])
    except (ValueError, TypeError, KeyError, OSError, ExecutorError):
        raise SystemExit("executor configuration invalid") from None


if __name__ == "__main__":
    main()
