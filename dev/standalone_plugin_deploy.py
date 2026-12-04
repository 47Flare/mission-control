"""Host-owned, offline wheel update for the standalone DEV runtime.

Run only as root inside CT 47000 after the source commit and artifact digest
have been independently approved. It never accepts a shell command or plugin
code path. The web process does not call this module.
"""
from __future__ import annotations

import argparse
import base64
import configparser
import contextlib
import csv
import fcntl
import hashlib
import importlib.metadata
import io
import json
import os
import posixpath
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from email.parser import Parser
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path("/opt/47flare-core-standalone")
INSTANCE = ROOT / "instance"
VENV = ROOT / "venv"
STAGING = ROOT / "staging"
ARTIFACT_RECEIPT_DIR = ROOT / "private-artifact-receipts"
EXECUTOR_REVISION = "mc-devops-executor-update-02"
SERVICES = (
    "47flare-core-standalone.service",
    "47flare-core-plugin-worker.service",
    "47flare-application-gateway-host.service",
)
REQUIRED_HEALTH_SERVICES = SERVICES + ("47flare-application-gateway-proxy.service",)
HEALTH = "https://mc.47flare.com/core/health"
GATEWAY_HEALTH = "https://core.47flare.com/application-gateway/demo/health"
MAX_WHEEL = 25 * 1024 * 1024
SFTP_030_WHEEL_SHA256 = (
    "7613cec9daae96f9ffa88c36d330e1d70f76d5662ea4884baa37cc04df3cba42"
)
SFTP_030_REQUIRED_PORTS = {
    "sftp-manager", "core.account_context", "core.account_directory",
    "core.service_entitlements",
}
SFTP_030_REQUIRED_RESOURCE_TYPES = {
    "sftp_access", "hosting", "server", "virtual_machine", "container",
}
SFTP_030_REQUIRED_RESOURCE_RELATIONS = {
    "servers-manager.server.hosts_hosting",
    "servers-manager.virtual_machine.hosts_hosting",
    "servers-manager.container.hosts_hosting",
}
BACKUP_MANAGER_133_WHEEL_SHA256 = (
    "42077c252a505728a00898a8dd615afab2dff37dccb112e3204c25b79ac282f9"
)
MAX_INSTALLED_RECORD_BYTES = 8 * 1024 * 1024
MAX_INSTALLED_METADATA_BYTES = 1024 * 1024
MAX_INSTALLED_DIRECT_URL_BYTES = 64 * 1024
MAX_INSTALLED_FILE_BYTES = 64 * 1024 * 1024
MAX_INSTALLED_TOTAL_BYTES = 256 * 1024 * 1024
MAX_INSTALLED_RECORD_ENTRIES = 10000

# Reviewed candidate artifacts for the Patricia account-association tranche.
# payload_sha256 is SHA-256 over sorted [wheel-member path, member SHA-256]
# pairs, excluding RECORD plus pip-generated INSTALLER/REQUESTED/direct_url.json.
# These pins identify the source-reviewed candidates; they do not activate them.
PATRICIA_ASSOCIATION_ARTIFACTS = {
    "servers-manager": {
        "distribution": "47flare-servers-manager-plugin",
        "version": "1.5.16",
        "source_commit": "6a9a398fb90de8b069b56c9703f6bd63c090f0a4",
        "wheel_sha256": "561505ea879f18efd9e86d7cc86b21bb7563ca89d83157304fc4c147e3da20c4",
        "payload_sha256": "99672d5fdb6945b8344aae371b3d8e562936fd219e06b1d99a197bb1ef2151f5",
        "scan_roots": ["47flare_servers_manager_plugin-1.5.16.dist-info", "servers_manager"],
        "members_sha256": "ff099e14fc95211bf3dc22f3b64314c351ae30f73546bf5e10c4d8b209fa8df5",
        "console_scripts": {},
    },
    "sql-manager": {
        "distribution": "47flare-sql-manager-plugin",
        "version": "0.7.27",
        "source_commit": "8d0af6616f51740b0f12dd5534e29253e6e922c3",
        "wheel_sha256": "4d274d0617d7a07724954262ba16a951b5829bbddc0bccc6a2ae15c9cd1e8d86",
        "payload_sha256": "862d6fc208f3087fabdae6327e5f6903110b11791f7ae8d6c206074bd0251da8",
        "scan_roots": ["47flare_sql_manager_plugin-0.7.27.dist-info", "flare_sql_manager"],
        "members_sha256": "2fc3135cd2b730b29c60fef7377af8ec3f4c1162dc647d0caa87570e0627865c",
        "console_scripts": {},
    },
    "domain-watcher": {
        "distribution": "47flare-domain-watcher",
        "version": "0.2.8",
        "source_commit": "121c907977f011c7a23e4267608b0396aedc41a9",
        "wheel_sha256": "dd20572657daa6cc95c9db0ad25fa9c2cc9ba609a1a60a9503fd7eac8e776674",
        "payload_sha256": "279b12ef2d81317cbb4480c8c5fda15ba64e44abc0fa849bbbda4f89fa5f939b",
        "scan_roots": ["47flare_domain_watcher-0.2.8.dist-info", "domain_watcher"],
        "members_sha256": "2ddfbb01357745d83fe4d7c76cc6b9c0c91a9e933ddd38ff6864b262736429ce",
        "console_scripts": {"domain-watcher-worker": "domain_watcher.worker:main"},
    },
}


def fail(code: str) -> None:
    raise RuntimeError(code)


def run(*argv: str, cwd: Path | None = None) -> str:
    completed = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                               timeout=300, check=False)
    if completed.returncode:
        fail("command_failed:" + Path(argv[0]).name)
    return completed.stdout.strip()


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _safe_package_path(value: str) -> str:
    if (not isinstance(value, str) or not value or "\\" in value
            or value.startswith("/") or posixpath.normpath(value) != value
            or any(part in {"", ".", ".."} for part in value.split("/"))):
        fail("installed_record_path_invalid")
    return value


def _payload_digest(rows: list[tuple[str, str]]) -> str:
    encoded = json.dumps(sorted(rows), separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def _member_names_digest(names: list[str] | set[str]) -> str:
    encoded = json.dumps(sorted(names), separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def _scan_installed_roots(base: Path, roots: list[str]) -> tuple[set[str], set[str]]:
    """List all files below pinned package roots without following symlinks."""
    found: set[str] = set()
    directories_found: set[str] = set()

    def onerror(_error):
        fail("installed_package_tree_unreadable")

    for root_name in roots:
        _safe_package_path(root_name)
        root_path = base / root_name
        try:
            root_info = root_path.lstat()
        except OSError:
            fail("installed_package_tree_missing")
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            fail("installed_package_tree_invalid")
        for directory, subdirectories, files in os.walk(
                root_path, topdown=True, followlinks=False, onerror=onerror):
            directory_path = Path(directory)
            directories_found.add(directory_path.relative_to(base).as_posix())
            for name in subdirectories:
                child = directory_path / name
                try:
                    info = child.lstat()
                except OSError:
                    fail("installed_package_tree_unreadable")
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                    fail("installed_package_tree_invalid")
            for name in files:
                child = directory_path / name
                try:
                    info = child.lstat()
                except OSError:
                    fail("installed_package_tree_unreadable")
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    fail("installed_package_tree_invalid")
                relative = child.relative_to(base).as_posix()
                if relative in found:
                    fail("installed_package_tree_duplicate")
                found.add(relative)
                if len(found) > MAX_INSTALLED_RECORD_ENTRIES:
                    fail("installed_package_tree_size_limit_exceeded")
    return found, directories_found


def _expected_console_script_records(base: Path, venv_root: Path,
                                    scripts: dict[str, str]) -> dict[str, Path]:
    if not isinstance(scripts, dict) or len(scripts) > 16:
        fail("installed_console_scripts_invalid")
    if not scripts:
        return {}
    if os.name == "posix":
        scripts_dir = venv_root / "bin"
        suffixes = ("",)
    elif os.name == "nt":
        scripts_dir = venv_root / "Scripts"
        suffixes = (".exe",)
    else:
        fail("installed_console_scripts_platform_invalid")
    result: dict[str, Path] = {}
    for name, target in scripts.items():
        if (not isinstance(name, str) or not name or "/" in name or "\\" in name
                or not isinstance(target, str) or ":" not in target):
            fail("installed_console_scripts_invalid")
        matches = [scripts_dir / f"{name}{suffix}" for suffix in suffixes]
        present = [path for path in matches if path.is_file()]
        if len(present) != 1:
            fail("installed_console_script_missing")
        try:
            script_info = present[0].lstat()
        except OSError:
            fail("installed_console_script_missing")
        if stat.S_ISLNK(script_info.st_mode) or not stat.S_ISREG(script_info.st_mode):
            fail("installed_console_script_path_invalid")
        if os.name == "posix" and not (script_info.st_mode & 0o111):
            fail("installed_console_script_not_executable")
        script_path = present[0].resolve(strict=True)
        if not script_path.is_relative_to(venv_root.resolve(strict=True)):
            fail("installed_console_script_path_invalid")
        record_name = Path(os.path.relpath(script_path, base)).as_posix()
        if record_name in result:
            fail("installed_console_scripts_invalid")
        result[record_name] = script_path
    return result


def _read_bounded_regular_file(path: Path, *, max_bytes: int, code: str) -> bytes:
    try:
        info = path.lstat()
    except OSError:
        fail(code)
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_size < 0 or info.st_size > max_bytes):
        fail(code)
    try:
        with path.open("rb") as stream:
            content = stream.read(max_bytes + 1)
    except OSError:
        fail(code)
    if len(content) != info.st_size or len(content) > max_bytes:
        fail(code)
    return content


def _assert_installed_path_is_root_owned(path: Path, *, allowed_root: Path,
                                         expected_uid: int = 0,
                                         trusted_root: Path | None = None) -> None:
    """Reject writable-by-service paths up to the trusted filesystem root."""
    allowed_root = allowed_root.resolve(strict=True)
    trusted_root = (trusted_root or Path("/")).resolve(strict=True)
    if not path.resolve(strict=True).is_relative_to(allowed_root):
        fail("installed_path_permissions_invalid")
    current = path
    while True:
        try:
            info = current.lstat()
        except OSError:
            fail("installed_path_permissions_invalid")
        is_leaf = current == path
        if (stat.S_ISLNK(info.st_mode)
                or (is_leaf and not stat.S_ISREG(info.st_mode))
                or (not is_leaf and not stat.S_ISDIR(info.st_mode))
                or info.st_uid != expected_uid
                or stat.S_IMODE(info.st_mode) & 0o022):
            fail("installed_path_permissions_invalid")
        if current == trusted_root:
            return
        parent = current.parent
        if not parent.is_relative_to(trusted_root):
            fail("installed_path_permissions_invalid")
        current = parent


def _direct_url_wheel_hash(distribution) -> tuple[str, str | None]:
    info_path = getattr(distribution, "_path", None)
    if not isinstance(info_path, Path):
        return "not_recorded", None
    direct_url_path = info_path / "direct_url.json"
    if not direct_url_path.exists():
        return "not_recorded", None
    try:
        raw = _read_bounded_regular_file(
            direct_url_path, max_bytes=MAX_INSTALLED_DIRECT_URL_BYTES,
            code="installed_direct_url_invalid")
        value = json.loads(raw)
        if not isinstance(value, dict) or urlsplit(value.get("url", "")).scheme != "file":
            return "invalid", None
        archive = value.get("archive_info")
        if not isinstance(archive, dict):
            return "invalid", None
        hashes = archive.get("hashes", {})
        if not isinstance(hashes, dict):
            return "invalid", None
        modern = hashes.get("sha256")
        legacy = archive.get("hash")
        if legacy is not None:
            if not isinstance(legacy, str) or not legacy.startswith("sha256="):
                return "invalid", None
            legacy = legacy[7:]
        if modern is not None and legacy is not None and modern != legacy:
            return "invalid", None
        observed = modern or legacy
        if (not isinstance(observed, str) or len(observed) != 64
                or any(char not in "0123456789abcdef" for char in observed)):
            return "invalid", None
        return "recorded", observed
    except (TypeError, ValueError, json.JSONDecodeError):
        return "invalid", None


def verify_installed_distribution_payload(distribution, expectation: dict,
                                          *, allowed_root: Path,
                                          require_secure_ownership: bool = True) -> dict:
    """Verify installed package files against an exact reviewed wheel payload.

    This read-only check distinguishes payload equivalence from the pip-recorded
    archive hash. It never imports plugin code or reads application databases.
    """
    root = allowed_root.resolve(strict=True)
    info_path = getattr(distribution, "_path", None)
    if not isinstance(info_path, Path):
        fail("installed_distribution_metadata_invalid")
    try:
        info_dir = info_path.resolve(strict=True)
        base = Path(distribution.locate_file("")).resolve(strict=True)
    except OSError:
        fail("installed_distribution_metadata_invalid")
    if (info_dir.parent != base or not info_dir.name.endswith(".dist-info")
            or not info_dir.is_relative_to(root) or not base.is_relative_to(root)):
        fail("installed_distribution_root_invalid")
    if require_secure_ownership:
        _assert_installed_path_is_root_owned(info_dir / "METADATA", allowed_root=root)
    metadata_bytes = _read_bounded_regular_file(
        info_dir / "METADATA", max_bytes=MAX_INSTALLED_METADATA_BYTES,
        code="installed_distribution_metadata_invalid")
    try:
        parsed_metadata = Parser().parsestr(metadata_bytes.decode("utf-8"))
    except (UnicodeError, ValueError):
        fail("installed_distribution_metadata_invalid")
    expected_name = expectation["distribution"]
    actual_name = str(parsed_metadata.get("Name", ""))
    normalize = lambda value: value.lower().replace("_", "-")
    if (normalize(actual_name) != normalize(expected_name)
            or parsed_metadata.get("Version") != expectation["version"]):
        fail("installed_distribution_identity_mismatch")

    entry_points_path = info_dir / "entry_points.txt"
    entry_points_bytes = _read_bounded_regular_file(
        entry_points_path, max_bytes=MAX_INSTALLED_METADATA_BYTES,
        code="installed_entry_points_invalid")
    entry_points = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        entry_points.read_string(entry_points_bytes.decode("utf-8"))
        actual_console_scripts = dict(entry_points.items("console_scripts")) \
            if entry_points.has_section("console_scripts") else {}
    except (UnicodeError, configparser.Error):
        fail("installed_entry_points_invalid")
    expected_console_scripts = expectation.get("console_scripts")
    if actual_console_scripts != expected_console_scripts:
        fail("installed_console_scripts_mismatch")
    console_script_records = _expected_console_script_records(
        base, root, expected_console_scripts)

    record_file = info_dir / "RECORD"
    if require_secure_ownership:
        _assert_installed_path_is_root_owned(record_file, allowed_root=root)
    record_bytes = _read_bounded_regular_file(
        record_file, max_bytes=MAX_INSTALLED_RECORD_BYTES,
        code="installed_record_invalid")
    try:
        rows = list(csv.reader(io.StringIO(record_bytes.decode("utf-8"))))
    except (OSError, UnicodeError, csv.Error):
        fail("installed_record_unreadable")
    if not rows or len(rows) > MAX_INSTALLED_RECORD_ENTRIES:
        fail("installed_record_invalid")
    record: dict[str, tuple[str, str]] = {}
    for row in rows:
        if len(row) != 3:
            fail("installed_record_invalid")
        name = row[0] if row[0] in console_script_records else _safe_package_path(row[0])
        if name in record:
            fail("installed_record_duplicate_path")
        record[name] = (row[1], row[2])
    expected_record_name = f"{info_dir.name}/RECORD"
    if (expected_record_name not in record
            or sum(name.endswith(".dist-info/RECORD") for name in record) != 1):
        fail("installed_record_ambiguous")
    if set(record) & set(console_script_records) != set(console_script_records):
        fail("installed_console_script_record_missing")
    payload_rows: list[tuple[str, str]] = []
    record_verified = 0
    total_bytes = 0
    generated_paths = {
        f"{info_dir.name}/{name}"
        for name in ("INSTALLER", "REQUESTED", "direct_url.json")
    }
    installed_paths, installed_directories = _scan_installed_roots(
        base, expectation["scan_roots"])
    generated_paths_present = installed_paths & generated_paths
    installed_payload_paths = installed_paths - generated_paths_present - {expected_record_name}
    record_payload_paths = (set(record) - generated_paths - {expected_record_name}
                            - set(console_script_records))
    expected_directories: set[str] = set()
    for name in set(record) - set(console_script_records):
        parent = posixpath.dirname(name)
        while parent:
            expected_directories.add(parent)
            parent = posixpath.dirname(parent)
    if (installed_payload_paths != record_payload_paths
            or installed_directories != expected_directories
            or _member_names_digest(installed_payload_paths) != expectation["members_sha256"]):
        fail("installed_package_tree_mismatch")
    for name in record:
        candidate = (console_script_records[name] if name in console_script_records
                     else base.joinpath(*name.split("/")))
        try:
            resolved = candidate.resolve(strict=True)
            info = candidate.lstat()
        except OSError:
            fail("installed_record_file_missing")
        expected_parent = root if name in console_script_records else base
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or not resolved.is_relative_to(expected_parent)
                or not resolved.is_relative_to(root)):
            fail("installed_record_file_invalid")
        if require_secure_ownership:
            _assert_installed_path_is_root_owned(candidate, allowed_root=root)
        hash_field, size_field = record[name]
        if name == expected_record_name:
            if hash_field or size_field:
                fail("installed_record_self_hash_invalid")
            continue
        if (not hash_field.startswith("sha256=") or not size_field.isdigit()):
            fail("installed_record_hash_missing")
        declared_size = int(size_field)
        total_bytes += declared_size
        if declared_size > MAX_INSTALLED_FILE_BYTES or total_bytes > MAX_INSTALLED_TOTAL_BYTES:
            fail("installed_payload_size_limit_exceeded")
        if info.st_size != declared_size:
            fail("installed_record_hash_mismatch")
        try:
            with candidate.open("rb") as stream:
                content = stream.read(MAX_INSTALLED_FILE_BYTES + 1)
        except OSError:
            fail("installed_record_file_missing")
        if len(content) != declared_size:
            fail("installed_record_hash_mismatch")
        expected_hash = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode("ascii").rstrip("=")
        if (hash_field[7:] != expected_hash or int(size_field) != len(content)):
            fail("installed_record_hash_mismatch")
        record_verified += 1
        if name not in generated_paths and name not in console_script_records:
            payload_rows.append((name, hashlib.sha256(content).hexdigest()))

    payload_sha256 = _payload_digest(payload_rows)
    payload_matches = payload_sha256 == expectation["payload_sha256"]
    archive_hash_status, observed_wheel_sha256 = _direct_url_wheel_hash(distribution)
    wheel_hash_matches = (observed_wheel_sha256 == expectation["wheel_sha256"]
                          if archive_hash_status == "recorded" else None)
    if not payload_matches:
        status_value = "payload_mismatch"
    elif archive_hash_status == "invalid":
        status_value = "payload_match_archive_record_invalid"
    elif wheel_hash_matches is True:
        # direct_url.json is writable installation metadata, not a signed
        # receipt. Report the recorded claim without upgrading it to proof of
        # the exact archive used by the installer.
        status_value = "payload_match_recorded_wheel_hash"
    elif wheel_hash_matches is False:
        status_value = "payload_match_different_wheel"
    else:
        status_value = "payload_match_wheel_hash_unavailable"
    return {
        "status": status_value,
        "verification_scope": "pinned_package_and_dist_info_roots",
        "generated_console_script_verification": "presence_and_record_hash_only",
        "plugin": expectation["plugin"],
        "version": expectation["version"],
        "source_commit": expectation["source_commit"],
        "expected_wheel_sha256": expectation["wheel_sha256"],
        "recorded_wheel_sha256": observed_wheel_sha256,
        "wheel_hash_status": archive_hash_status,
        "wheel_hash_matches": wheel_hash_matches,
        "payload_sha256": payload_sha256,
        "payload_matches": payload_matches,
        "record_files_verified": record_verified,
    }


@contextlib.contextmanager
def shared_existing_deploy_lock(path: Path):
    """Take a non-blocking shared lock without creating or changing the file."""
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        fail("safe_lock_open_unavailable")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | nofollow
    try:
        fd = os.open(path, flags)
    except OSError:
        fail("deploy_lock_unavailable")
    locked = False
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o077):
            fail("deploy_lock_permissions_invalid")
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except (BlockingIOError, OSError, AttributeError):
            fail("deployment_busy_or_lock_unavailable")
        locked = True
        yield
    finally:
        if locked:
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def verify_installed_plugin_artifact(plugin: str) -> dict:
    expectation = PATRICIA_ASSOCIATION_ARTIFACTS.get(plugin)
    if expectation is None:
        fail("plugin_not_in_verifier_allowlist")
    try:
        distribution = importlib.metadata.distribution(expectation["distribution"])
        return verify_installed_distribution_payload(
            distribution, {"plugin": plugin, **expectation}, allowed_root=VENV)
    except RuntimeError:
        raise
    except importlib.metadata.PackageNotFoundError:
        fail("installed_distribution_missing")
    except Exception:
        # Never leak host paths, metadata, or parser details in a diagnostic.
        fail("installed_distribution_metadata_invalid")


def _receipt_hash(receipt: dict) -> str:
    value = dict(receipt)
    value.pop("receipt_sha256", None)
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_installed_plugin_receipts(plugin: str) -> dict:
    if plugin not in PATRICIA_ASSOCIATION_ARTIFACTS:
        fail("plugin_not_in_verifier_allowlist")
    directory = ARTIFACT_RECEIPT_DIR
    try:
        root_info = ROOT.lstat()
        if not directory.exists() and not directory.is_symlink():
            return {"status": "no_receipts", "plugin": plugin, "receipts": []}
        directory_info = directory.lstat()
    except OSError:
        fail("installed_receipt_directory_invalid")
    if (stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != 0 or stat.S_IMODE(root_info.st_mode) & 0o022
            or stat.S_ISLNK(directory_info.st_mode) or not stat.S_ISDIR(directory_info.st_mode)
            or directory_info.st_uid != 0 or stat.S_IMODE(directory_info.st_mode) != 0o700):
        fail("installed_receipt_directory_invalid")
    try:
        paths = sorted(directory.glob(f"{plugin}-*.json"))
    except OSError:
        fail("installed_receipt_list_failed")
    if len(paths) > 1000:
        fail("installed_receipt_count_limit_exceeded")
    verified = []
    for path in paths:
        info = path.lstat()
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 16 * 1024):
            fail("installed_receipt_file_invalid")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
            with os.fdopen(fd, "rb") as stream:
                raw = stream.read(16 * 1024 + 1)
        except OSError:
            fail("installed_receipt_read_failed")
        if len(raw) > 16 * 1024:
            fail("installed_receipt_too_large")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            fail("installed_receipt_invalid")
        if (not isinstance(value, dict) or value.get("format") != 1
                or value.get("receipt_type") != "host_observed_installed_payload"
                or value.get("plugin") != plugin
                or value.get("payload_matches") is not True
                or value.get("archive_hash_attested") is not False
                or value.get("version") != PATRICIA_ASSOCIATION_ARTIFACTS[plugin]["version"]
                or value.get("source_commit") != PATRICIA_ASSOCIATION_ARTIFACTS[plugin]["source_commit"]
                or value.get("expected_wheel_sha256") != PATRICIA_ASSOCIATION_ARTIFACTS[plugin]["wheel_sha256"]
                or value.get("receipt_sha256") != _receipt_hash(value)):
            fail("installed_receipt_integrity_mismatch")
        verified.append({"recorded_at_utc_epoch": value["recorded_at_utc_epoch"],
                         "receipt_sha256": value["receipt_sha256"],
                         "observed_payload_sha256": value["observed_payload_sha256"],
                         "recorded_wheel_hash_status": value["recorded_wheel_hash_status"],
                         "archive_hash_attested": False})
    return {"status": "receipts_verified" if verified else "no_receipts",
            "plugin": plugin, "receipts": verified}


def write_installed_plugin_receipt(plugin: str) -> dict:
    """Record a root-owned observation, separate from read-only verification.

    The receipt attests only that the host helper observed a pinned installed
    payload at a timestamp. It deliberately does not attest the wheel archive:
    pip's direct_url.json is writable installation metadata, not trusted proof.
    """
    result = verify_installed_plugin_artifact(plugin)
    if not result.get("payload_matches"):
        fail("installed_payload_not_eligible_for_receipt")
    expectation = PATRICIA_ASSOCIATION_ARTIFACTS[plugin]
    now = int(time.time())
    receipt = {
        "format": 1,
        "receipt_type": "host_observed_installed_payload",
        "recorded_at_utc_epoch": now,
        "plugin": plugin,
        "version": expectation["version"],
        "source_commit": expectation["source_commit"],
        "expected_wheel_sha256": expectation["wheel_sha256"],
        "observed_payload_sha256": result["payload_sha256"],
        "payload_matches": True,
        "recorded_wheel_sha256": result["recorded_wheel_sha256"],
        "recorded_wheel_hash_status": result["wheel_hash_status"],
        "archive_hash_attested": False,
        "verification_scope": result["verification_scope"],
        "generated_console_script_verification": result[
            "generated_console_script_verification"],
    }
    receipt["receipt_sha256"] = _receipt_hash(receipt)
    try:
        root_info = ROOT.lstat()
        if (stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode)
                or root_info.st_uid != 0 or stat.S_IMODE(root_info.st_mode) & 0o022):
            fail("installed_receipt_root_invalid")
        directory = ARTIFACT_RECEIPT_DIR
        if directory.exists() or directory.is_symlink():
            info = directory.lstat()
            if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
                fail("installed_receipt_directory_invalid")
        else:
            directory.mkdir(mode=0o700)
            os.chown(directory, 0, 0)
        encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
        filename = f"{plugin}-{now}-{os.urandom(8).hex()}.json"
        target = directory / filename
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
        created = False
        fd = os.open(target, flags, 0o600)
        created = True
        try:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception as exc:
        if locals().get("created", False):
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
        if isinstance(exc, RuntimeError):
            raise
        fail("installed_receipt_write_failed")
    return {"status": "receipt_recorded", **receipt}


def _approved_sftp_030_contract_update(plugin: str, version: str, sha256: str,
                                       spec: dict, previous: dict,
                                       candidate: dict) -> bool:
    """Allow only the owner-approved SFTP 0.2.6 -> 0.3.0 manifest delta.

    The wheel digest and exact expected manifest are pinned here; host catalog
    scopes must also be present before this compatibility approval is usable.
    All unrelated contract changes remain rejected by the normal preflight.
    """
    if (plugin != "sftp-manager" or version != "0.3.0"
            or sha256 != SFTP_030_WHEEL_SHA256
            or previous.get("name") != "sftp-manager"
            or previous.get("version") != "0.2.6"):
        return False
    expected = json.loads(json.dumps(previous))
    expected["version"] = "0.3.0"
    expected["services"] = list(previous.get("services", ())) + [
        "sftp-manager.access"
    ]
    registry = expected.get("resource_registry")
    if not isinstance(registry, dict) or registry.get("relations") != []:
        return False
    registry["relations"] = [{
        "id": "sftp-manager.access.on_hosting",
        "source_type": "sftp_access",
        "target_type": "hosting",
    }]
    if candidate != expected:
        return False
    return (
        SFTP_030_REQUIRED_PORTS.issubset(set(spec.get("port_keys", ())))
        and SFTP_030_REQUIRED_RESOURCE_TYPES.issubset(
            set(spec.get("resource_read_types", ())))
        and SFTP_030_REQUIRED_RESOURCE_RELATIONS.issubset(
            set(spec.get("resource_read_relations", ())))
    )


def _approved_backup_manager_133_contract_update(
        plugin: str, version: str, sha256: str, spec: dict,
        previous: dict, candidate: dict) -> bool:
    """Approve only Backup Manager 1.3.2 -> 1.3.3's reviewed Registry type.

    The exact wheel digest and manifest delta are pinned. The host catalog must
    independently approve the customer-storage port before this rule can pass.
    """
    if (plugin != "backup-manager" or version != "1.3.3"
            or sha256 != BACKUP_MANAGER_133_WHEEL_SHA256
            or previous.get("name") != "backup-manager"
            or previous.get("version") != "1.3.2"
            or "resource_registry" in previous):
        return False
    expected = json.loads(json.dumps(previous))
    expected["version"] = "1.3.3"
    expected["resource_registry"] = {
        "version": 1,
        "types": [{"id": "backup_archive", "version": "1.0.0",
                   "metadata": {}}],
        "relations": [],
    }
    return (candidate == expected
            and "core.customer_storage" in set(spec.get("port_keys", ())))


def wheel_preflight(wheel: Path, *, plugin: str, version: str, sha256: str) -> str:
    if (wheel.parent != STAGING or wheel.is_symlink() or not wheel.is_file()
            or wheel.stat().st_size > MAX_WHEEL or digest(wheel) != sha256):
        fail("wheel_not_approved_or_invalid")
    if wheel.stat().st_uid != 0 or wheel.stat().st_mode & 0o022:
        fail("wheel_permissions_invalid")
    catalog_path = INSTANCE / "plugins.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    specs = [item for item in catalog["plugins"] if item["name"] == plugin]
    if not specs:
        # Some first-party distributions are approved in Core's fixed catalogue.
        # Read that host-owned tuple without importing plugin code.
        sys.path.insert(0, str(ROOT / "current" / "app"))
        from core.plugin_sources import _CATALOG
        specs = [{"name": row[0], "distribution_name": row[1],
                  "manifest_path": row[2], "entry_point_name": row[4],
                  "entry_point_value": row[5]}
                 for row in _CATALOG if row[0] == plugin]
    if len(specs) != 1:
        fail("plugin_not_in_host_catalog")
    spec = specs[0]
    with zipfile.ZipFile(wheel) as archive:
        members = archive.infolist()
        names = [member.filename for member in members]
        if len(names) != len(set(names)) or any(
            name.startswith("/") or ".." in Path(name).parts or "\\" in name
            for name in names
        ) or len(members) > 10000 or sum(member.file_size for member in members) > 100 * 1024 * 1024 or any(
            member.file_size > 20 * 1024 * 1024 or stat.S_ISLNK(member.external_attr >> 16)
            for member in members
        ):
            fail("wheel_member_invalid")
        manifest = json.loads(archive.read(spec["manifest_path"]))
        metadata_files = [name for name in names if name.endswith(".dist-info/METADATA")]
        entry_files = [name for name in names if name.endswith(".dist-info/entry_points.txt")]
        if len(metadata_files) != 1 or len(entry_files) != 1:
            fail("wheel_metadata_ambiguous")
        metadata = Parser().parsestr(archive.read(metadata_files[0]).decode())
        entries = configparser.ConfigParser(interpolation=None)
        entries.read_string(archive.read(entry_files[0]).decode())
    if (manifest.get("name") != plugin or manifest.get("version") != version
            or manifest.get("entrypoint") != spec["entry_point_value"]
            or manifest.get("api_min") != "1.1.0"
            or manifest.get("api_max") != "1.1.0"
            or metadata.get("Name", "").lower().replace("_", "-")
            != spec["distribution_name"].lower().replace("_", "-")
            or metadata.get("Version") != version
            or entries.get("47flare.core.plugins", spec["entry_point_name"], fallback=None)
            != spec["entry_point_value"]):
        fail("wheel_manifest_or_catalog_mismatch")
    installed = importlib.metadata.distribution(spec["distribution_name"])
    previous_manifest = json.loads(installed.locate_file(spec["manifest_path"]).read_text(encoding="utf-8"))
    contract_fields = ("permissions", "services", "resource_registry", "dependencies",
                       "configuration", "configuration_schema", "entrypoint", "api_min", "api_max")
    contract_changed = any(
        previous_manifest.get(field) != manifest.get(field)
        for field in contract_fields)
    approved_contract_update = (
        _approved_sftp_030_contract_update(
            plugin, version, sha256, spec, previous_manifest, manifest)
        or _approved_backup_manager_133_contract_update(
            plugin, version, sha256, spec, previous_manifest, manifest)
    )
    if contract_changed and not approved_contract_update:
        fail("wheel_contract_change_requires_host_approval")
    if (installed.requires or []) != (metadata.get_all("Requires-Dist") or []):
        fail("wheel_dependency_change_requires_host_approval")
    return spec["distribution_name"]


def sqlite_backups(destination: Path) -> int:
    count = 0
    for source in INSTANCE.rglob("*"):
        if source.suffix not in {".sqlite", ".sqlite3"}:
            continue
        if source.is_symlink() or not source.is_file():
            fail("sqlite_source_invalid")
        target = destination / source.relative_to(INSTANCE)
        target.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(f"file:{source}?mode=ro", uri=True) as src:
            with sqlite3.connect(target) as dst:
                src.backup(dst)
                if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    fail("sqlite_backup_integrity_failed")
        count += 1
    if count < 1:
        fail("sqlite_backup_empty")
    return count


def healthy() -> bool:
    for service in REQUIRED_HEALTH_SERVICES:
        if subprocess.run(("systemctl", "is-active", "--quiet", service),
                          timeout=10).returncode:
            return False
    heartbeat = INSTANCE / "plugin-events.sqlite3"
    try:
        with sqlite3.connect(f"file:{heartbeat.as_posix()}?mode=ro", uri=True, timeout=5) as db:
            row = db.execute(
                "SELECT value,changed_at FROM core_notification_config WHERE key='worker_state'"
            ).fetchone()
        if not row or row[0] != "ok" or float(row[1]) < time.time() - 300:
            return False
    except (sqlite3.Error, TypeError, ValueError, OSError):
        return False
    for url in (HEALTH, GATEWAY_HEALTH):
        try:
            with urllib.request.urlopen(url, timeout=8) as response:
                if response.status != 200:
                    return False
        except (OSError, urllib.error.URLError):
            return False
    return True


def wait_healthy() -> bool:
    for _ in range(24):
        if healthy():
            return True
        time.sleep(2)
    return False


@contextlib.contextmanager
def lock(path: Path, *, create: bool = True):
    flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
    if create:
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            fail("lock_permissions_invalid")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plugin")
    parser.add_argument("--version")
    parser.add_argument("--sha256")
    parser.add_argument("--wheel")
    parser.add_argument("--predecessor")
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--verify-installed", action="store_true")
    parser.add_argument("--record-installed-receipt", action="store_true")
    parser.add_argument("--verify-installed-receipts", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0 or not all(path.is_dir() for path in (ROOT, INSTANCE, VENV, STAGING)):
        fail("host_environment_invalid")
    if args.verify_installed or args.record_installed_receipt or args.verify_installed_receipts:
        if (sum((args.verify_installed, args.record_installed_receipt,
                 args.verify_installed_receipts)) != 1
                or args.check_only or args.version or args.sha256 or args.wheel
                or args.predecessor or not args.plugin):
            fail("installed_verifier_arguments_invalid")
        if VENV.is_symlink():
            fail("installed_venv_invalid")
        try:
            if args.record_installed_receipt:
                with lock(Path("/run/lock/47flare-plugin-deploy.lock"), create=False):
                    result = write_installed_plugin_receipt(args.plugin)
            elif args.verify_installed_receipts:
                with shared_existing_deploy_lock(Path("/run/lock/47flare-plugin-deploy.lock")):
                    result = verify_installed_plugin_receipts(args.plugin)
            else:
                with shared_existing_deploy_lock(Path("/run/lock/47flare-plugin-deploy.lock")):
                    result = verify_installed_plugin_artifact(args.plugin)
        except RuntimeError as exc:
            print(json.dumps({"status": "verification_failed",
                              "reason_code": str(exc)}, sort_keys=True))
            return 2
        except Exception:
            print(json.dumps({"status": "verification_failed",
                              "reason_code": "installed_artifact_verification_internal_error"},
                             sort_keys=True))
            return 2
        print(json.dumps(result, sort_keys=True))
        return 0 if result.get("payload_matches") else 2
    if not all((args.plugin, args.version, args.sha256, args.wheel, args.predecessor)):
        fail("deploy_arguments_missing")
    if not (len(args.sha256) == 64 and all(c in "0123456789abcdef" for c in args.sha256)):
        fail("sha256_invalid")
    wheel = Path(args.wheel)
    if not wheel.is_absolute():
        fail("wheel_path_invalid")
    with lock(Path("/run/lock/47flare-plugin-deploy.lock")):
        distribution = wheel_preflight(wheel, plugin=args.plugin, version=args.version,
                                       sha256=args.sha256)
        current_release = (ROOT / "current").resolve(strict=True)
        installed = run(str(VENV / "bin/python"), "-c",
                        "import importlib.metadata as m,sys;print(m.version(sys.argv[1]))",
                        distribution)
        if installed != args.predecessor or not healthy():
            fail("predecessor_or_health_changed")
        if args.check_only:
            print(json.dumps({"status": "preflight_ok", "plugin": args.plugin,
                              "version": args.version, "predecessor": installed,
                              "sha256": args.sha256}))
            return 0
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        backup = ROOT / "backups" / f"plugin-{args.plugin}-{stamp}"
        backup.mkdir(mode=0o700)
        db_count = sqlite_backups(backup / "sqlite")
        candidate = ROOT / f".venv-candidate-{args.plugin}-{stamp}"
        old = backup / "venv-previous"
        shutil.copytree(VENV, candidate, symlinks=True)
        run(str(candidate / "bin/python"), "-m", "pip", "--isolated", "install",
            "--no-index", "--no-deps", "--no-compile", "--upgrade", str(wheel))
        run(str(candidate / "bin/python"), "-m", "pip", "--isolated", "check")
        if run(str(candidate / "bin/python"), "-c",
               "import importlib.metadata as m,sys;print(m.version(sys.argv[1]))",
               distribution) != args.version:
            fail("candidate_version_invalid")
        if (ROOT / "current").resolve(strict=True) != current_release or not healthy():
            fail("concurrent_runtime_change")
        for service in reversed(SERVICES):
            run("systemctl", "stop", service)
        try:
            # Services have stopped, so web/worker cannot race the venv swap.
            with lock(INSTANCE / "plugin-operations.lock", create=False):
                os.replace(VENV, old)
                os.replace(candidate, VENV)
            for service in SERVICES:
                run("systemctl", "start", service)
            if not wait_healthy():
                fail("postdeploy_health_failed")
            if run(str(VENV / "bin/python"), "-c",
                   "import importlib.metadata as m,sys;print(m.version(sys.argv[1]))",
                   distribution) != args.version:
                fail("postdeploy_version_invalid")
        except BaseException:
            for service in reversed(SERVICES):
                subprocess.run(("systemctl", "stop", service), timeout=30)
            with lock(INSTANCE / "plugin-operations.lock", create=False):
                failed = backup / "venv-failed"
                if VENV.exists():
                    os.replace(VENV, failed)
                os.replace(old, VENV)
            for service in SERVICES:
                subprocess.run(("systemctl", "start", service), timeout=30)
            print(json.dumps({"status": "rolled_back", "backup": str(backup),
                              "health": wait_healthy()}))
            raise
        print(json.dumps({"status": "installed", "plugin": args.plugin,
                          "version": args.version, "sha256": args.sha256,
                          "backup": str(backup), "sqlite_backups": db_count,
                          "rollback_venv": str(old), "health": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
