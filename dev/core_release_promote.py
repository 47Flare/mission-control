#!/usr/bin/env python3
"""Package a selective Core overlay locally or promote it on the DEV host.

The host mode is intentionally pinned to the standalone Core instance in CT
47000. It clones the active release, applies regular-file overlays under app/,
backs up SQLite through the Online Backup API, coordinates with the existing
plugin deployment and composition locks, and automatically restores the prior
release if Core/Gateway/worker health checks fail.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import configparser
import csv
import email
import hashlib
import importlib.util
import io
import json
import os
try:
    import pwd
except ImportError:  # Linux host helper only.
    pwd = None
from pathlib import Path, PurePosixPath
import re
import shutil
import secrets
import sqlite3
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen


ROOT = Path("/opt/47flare-core-standalone")
INSTANCE = ROOT / "instance"
RELEASES = ROOT / "releases"
PRIVATE_BACKUPS = ROOT / "private-backups"
STAGING = ROOT / "private-staging"
VENV = ROOT / "venv"
DEPLOY_LOCK = Path("/run/lock/47flare-plugin-deploy.lock")
OPERATIONS_LOCK = INSTANCE / "plugin-operations.lock"
SERVICES = (
    "47flare-core-standalone.service",
    "47flare-core-plugin-worker.service",
    "47flare-application-gateway-host.service",
)
REQUIRED_HEALTH_SERVICES = SERVICES + ("47flare-application-gateway-proxy.service",)
CORE_HEALTH = "https://mc.47flare.com/core/health"
GATEWAY_HEALTH = "https://core.47flare.com/application-gateway/demo/health"
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_OVERLAY_BYTES = 16 * 1024 * 1024
SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{2,62}\Z")
SAFE_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
SAFE_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
SAFE_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
PREFLIGHT_ARTIFACTS = {
    "mcp": {
        "name": "47flare-mission-control-mcp", "version": "0.2.0",
        "requires_python": ">=3.11", "provides_extra": set(),
        "requires_dist": {"mcp==2.3.0"},
        "source_prefix": "plugins/mission_control_mcp/src/mission_control_mcp",
        "wheel_prefix": "mission_control_mcp", "top_level": {"mission_control_mcp"},
        "entry_points": {"console_scripts": {
            "mission-control-mcp": "mission_control_mcp.server:main",
            "mission-control-mcp-check": "mission_control_mcp.server:check_main",
            "mission-control-mcp-healthcheck": "mission_control_mcp.healthcheck:main",
        }},
    },
    "servers": {
        "name": "47flare-servers-manager-plugin", "version": "1.5.16",
        "requires_python": ">=3.11", "provides_extra": set(),
        "requires_dist": {"Flask<4,>=2.2"},
        "source_prefix": "servers_manager", "wheel_prefix": "servers_manager",
        "source_exclusions": {"servers_manager/README.md"},
        "top_level": {"servers_manager"},
        "entry_points": {"47flare.core.plugins": {
            "servers-manager": "servers_manager:create_plugin",
        }},
    },
    "sql": {
        "name": "47flare-sql-manager-plugin", "version": "0.7.27",
        "requires_python": ">=3.11", "provides_extra": {"mariadb", "ssh"},
        "requires_dist": {
            "Flask<4,>=2.2", 'PyMySQL==1.2.3; extra == "mariadb"',
            'PyMySQL==1.2.3; extra == "ssh"', 'paramiko==5.1.0; extra == "ssh"',
        },
        "source_prefix": "flare_sql_manager", "wheel_prefix": "flare_sql_manager",
        "top_level": {"flare_sql_manager"},
        "entry_points": {"47flare.core.plugins": {
            "sql-manager": "flare_sql_manager:create_plugin",
        }},
    },
    "domain": {
        "name": "47flare-domain-watcher", "version": "0.2.8",
        "requires_python": ">=3.11", "provides_extra": set(),
        "requires_dist": {"Flask<4,>=2.2"},
        "source_prefix": "domain_watcher", "wheel_prefix": "domain_watcher",
        "source_exclusions": {"domain_watcher/pyproject.toml"},
        "top_level": {"domain_watcher"},
        "entry_points": {
            "47flare.core.plugins": {
                "domain-watcher": "domain_watcher.plugin:create_plugin",
            },
            "console_scripts": {
                "domain-watcher-worker": "domain_watcher.worker:main",
            },
        },
    },
}
EXPECTED_POLICY_PLUGIN_VERSIONS = {
    "servers-manager": PREFLIGHT_ARTIFACTS["servers"]["version"],
    "sql-manager": PREFLIGHT_ARTIFACTS["sql"]["version"],
    "domain-watcher": PREFLIGHT_ARTIFACTS["domain"]["version"],
}

# One fixed, host-owned firewall profile. These hashes are filled from the
# reviewed source files and are intentionally not caller-selectable.
FIREWALL_PROFILE_ID = "mcp-loopback-18771-v1"
FIREWALL_STAGE = STAGING / FIREWALL_PROFILE_ID
FIREWALL_TARGETS = {
    "g63-core-standalone-firewall.nft": (Path("/etc/47flare-core-standalone/firewall.nft"), "b27cb36581c20415fee7e5d63c0ca0d118519ff83b663506027cd66a72274c68", 0o644),
    "g63-core-standalone-firewall-reapply.nft": (Path("/etc/47flare-core-standalone/firewall-reapply.nft"), "db968f948ee6e81e859efca5c969522651d69e43ea43e2107bbcdfe0c602f1ff", 0o644),
    "47flare-core-standalone-firewall-apply": (Path("/usr/local/sbin/47flare-core-standalone-firewall-apply"), "2c088b1e3c2a2b71fb3205c12ca61fa631cec44ba85c2094dee80b09107d9ced", 0o755),
    "47flare-core-standalone-firewall.service": (Path("/etc/systemd/system/47flare-core-standalone-firewall.service"), "877dcdf6ed4fb08195f90b030a9330f3141f4751788e903f12e4415eb44f50ee", 0o644),
    "47flare-mission-control-mcp.service": (Path("/etc/systemd/system/47flare-mission-control-mcp.service"), "6326113ccd6e26674a6d984192b0c5db7b7cb3260f40e7b4d09513dbee84ec7d", 0o644),
}
FIREWALL_BACKUP_PREFIX = "mcp-firewall-"


class DeployError(RuntimeError):
    pass


def _fail(code: str) -> None:
    raise DeployError(code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _safe_relative(value: object) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        _fail("overlay_path_invalid")
    path = PurePosixPath(value)
    if path.is_absolute() or re.match(r"^[A-Za-z]:", value) or any(
            part in {"", ".", ".."} for part in path.parts):
        _fail("overlay_path_invalid")
    if path.parts[0] in {".git", ".codex"}:
        _fail("overlay_path_invalid")
    return path.as_posix()


def _git(repo: Path, *args: str) -> bytes:
    try:
        return subprocess.check_output(["git", "-C", str(repo), *args],
                                       stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        _fail("source_git_read_failed")


def package_overlay(repo: Path, commit: str, branch: str, release: str,
                    files: list[str], output: Path) -> dict:
    repo = repo.resolve(strict=True)
    if not repo.is_dir() or not SAFE_COMMIT.fullmatch(commit):
        _fail("source_reference_invalid")
    if not SAFE_BRANCH.fullmatch(branch) or not SAFE_NAME.fullmatch(release):
        _fail("source_reference_invalid")
    try:
        resolved = _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
    except UnicodeDecodeError:
        _fail("source_reference_invalid")
    if resolved != commit:
        _fail("source_reference_invalid")
    parents = _git(repo, "rev-list", "--parents", "-n", "1", commit).decode().split()
    if len(parents) != 2:
        _fail("source_commit_parent_invalid")
    changed_paths = set(_git(repo, "diff-tree", "--no-commit-id", "--name-only",
                             "-r", parents[1], commit).decode().splitlines())
    if not files or len(files) != len(set(files)) or len(files) > 50:
        _fail("overlay_file_list_invalid")

    entries: dict[str, bytes] = {}
    for raw_path in files:
        rel = _safe_relative(raw_path)
        if rel.startswith("dev/") or rel.startswith(".github/"):
            _fail("overlay_scope_invalid")
        if rel not in changed_paths:
            _fail("overlay_file_not_changed_by_commit")
        tree_entry = _git(repo, "ls-tree", "-z", commit, "--", rel)
        parts = tree_entry.rstrip(b"\0").split(b"\t", 1)
        if len(parts) != 2 or parts[1].decode("utf-8", "strict") != rel:
            _fail("overlay_source_file_missing")
        metadata = parts[0].decode("ascii", "strict").split()
        if len(metadata) != 3 or metadata[0] != "100644" or metadata[1] != "blob":
            _fail("overlay_source_file_not_regular")
        content = _git(repo, "show", f"{commit}:{rel}")
        if len(content) > MAX_OVERLAY_BYTES:
            _fail("overlay_file_too_large")
        entries[rel] = content
    if sum(map(len, entries.values())) > MAX_OVERLAY_BYTES:
        _fail("overlay_payload_too_large")

    manifest = {
        "format": 1,
        "release": release,
        "source_branch": branch,
        "source_commit": commit,
        "files": {name: _sha256(data) for name, data in sorted(entries.items())},
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        for name, data in [("overlay.json", manifest_bytes),
                           *[(f"app/{rel}", body) for rel, body in sorted(entries.items())]]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600 if name == "overlay.json" else 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return manifest


def _validate_source_ref(repo: Path, branch: str, commit: str) -> None:
    try:
        repo = repo.resolve(strict=True)
    except (OSError, RuntimeError):
        _fail("source_reference_invalid")
    if not repo.is_dir() or not SAFE_BRANCH.fullmatch(branch) or not SAFE_COMMIT.fullmatch(commit):
        _fail("source_reference_invalid")
    current_branch = _git(repo, "branch", "--show-current").decode().strip()
    if current_branch != branch:
        _fail("source_branch_mismatch")
    if _git(repo, "status", "--porcelain"):
        _fail("source_worktree_dirty")
    resolved = _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
    if resolved != commit:
        _fail("source_commit_missing")
    remote_ref = f"refs/remotes/origin/{branch}"
    _git(repo, "cat-file", "-e", f"{remote_ref}^{{commit}}")
    try:
        subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", commit, remote_ref],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        _fail("source_commit_not_published")


def _validate_artifact_manifest(path: Path) -> list[dict[str, str]]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
        _fail("artifact_manifest_invalid")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        _fail("artifact_manifest_invalid")
    if not isinstance(raw, dict) or set(raw) != {"format", "artifacts"} or raw["format"] != 1:
        _fail("artifact_manifest_invalid")
    artifacts = raw["artifacts"]
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= 16:
        _fail("artifact_manifest_invalid")
    result = []
    roles = set()
    for item in artifacts:
        fields = {"role", "path", "sha256", "repository", "branch", "commit"}
        if not isinstance(item, dict) or set(item) != fields:
            _fail("artifact_manifest_invalid")
        role = item["role"]
        if (not isinstance(role, str) or role not in {"mcp", "servers", "sql", "domain"}
                or role in roles
                or not isinstance(item["path"], str) or not Path(item["path"]).is_absolute()
                or not isinstance(item["repository"], str)
                or not Path(item["repository"]).is_absolute()
                or not isinstance(item["branch"], str)
                or not isinstance(item["commit"], str)):
            _fail("artifact_manifest_invalid")
        roles.add(role)
        artifact_path = Path(item["path"])
        try:
            resolved_artifact = artifact_path.resolve(strict=True)
        except (OSError, RuntimeError):
            _fail("artifact_manifest_invalid")
        if (resolved_artifact != artifact_path or artifact_path.is_symlink()
                or not artifact_path.is_file() or artifact_path.stat().st_size > 512 * 1024 * 1024
                or not isinstance(item["sha256"], str) or not SAFE_SHA256.fullmatch(item["sha256"])
                ):
            _fail("artifact_manifest_invalid")
        expected = PREFLIGHT_ARTIFACTS[role]
        _validate_source_ref(Path(item["repository"]), item["branch"], item["commit"])
        if _file_sha256(artifact_path) != item["sha256"]:
            _fail("artifact_hash_mismatch")
        _verify_wheel(Path(item["repository"]), item["commit"], artifact_path, role)
        result.append({"role": role, "name": expected["name"], "version": expected["version"],
                       "sha256": item["sha256"], "commit": item["commit"],
                       "payload_verified": True})
    if roles != {"mcp", "servers", "sql", "domain"}:
        _fail("artifact_manifest_incomplete")
    return sorted(result, key=lambda row: row["role"])


def _verify_wheel(repository: Path, commit: str, wheel_path: Path, role: str) -> None:
    """Verify role-pinned wheel metadata, entry points, RECORD, and source payload."""
    expected = PREFLIGHT_ARTIFACTS[role]
    try:
        archive = zipfile.ZipFile(wheel_path)
    except (OSError, zipfile.BadZipFile):
        _fail("artifact_archive_invalid")
    with archive:
        if archive.testzip() is not None:
            _fail("artifact_archive_invalid")
        names = archive.namelist()
        if len(names) != len(set(names)):
            _fail("artifact_archive_invalid")
        normalized_name = re.sub(r"[-_.]+", "_", expected["name"]).casefold()
        dist_info_root = f"{normalized_name}-{expected['version']}.dist-info"
        dist_info_prefix = dist_info_root + "/"
        dist_info_files = {name[len(dist_info_prefix):] for name in names
                           if name.startswith(dist_info_prefix)}
        if dist_info_files != {"METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD"}:
            _fail("artifact_dist_info_invalid")
        dist_info_roots = {name.split("/", 1)[0] for name in names
                           if ".dist-info/" in name and name.count("/") >= 1}
        if dist_info_roots != {dist_info_root}:
            _fail("artifact_dist_info_invalid")
        metadata = email.message_from_bytes(archive.read(dist_info_prefix + "METADATA"))
        normalized = lambda value: re.sub(r"[-_.]+", "-", value).casefold()
        if (metadata.get_all("Name", []) != [expected["name"]]
                or metadata.get_all("Version", []) != [expected["version"]]):
            _fail("artifact_metadata_mismatch")
        if (metadata.get_all("Requires-Python", []) != [expected["requires_python"]]
                or set(metadata.get_all("Provides-Extra", [])) != expected["provides_extra"]
                or len(metadata.get_all("Provides-Extra", [])) != len(expected["provides_extra"])
                or set(metadata.get_all("Requires-Dist", [])) != expected["requires_dist"]
                or len(metadata.get_all("Requires-Dist", [])) != len(expected["requires_dist"])):
            _fail("artifact_dependency_metadata_mismatch")
        wheel_meta = email.message_from_bytes(archive.read(dist_info_prefix + "WHEEL"))
        if (wheel_meta.get("Root-Is-Purelib", "").casefold() != "true"
                or tuple(wheel_meta.get_all("Tag", [])) != ("py3-none-any",)):
            _fail("artifact_wheel_tags_mismatch")
        top_level = {line.strip() for line in archive.read(
            dist_info_prefix + "top_level.txt").decode("utf-8").splitlines() if line.strip()}
        if top_level != expected["top_level"]:
            _fail("artifact_top_level_mismatch")
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.optionxform = str
        try:
            parser.read_string(archive.read(dist_info_prefix + "entry_points.txt").decode("utf-8"))
        except (UnicodeError, configparser.Error):
            _fail("artifact_entry_points_invalid")
        actual_entry_points = {section: dict(parser.items(section)) for section in parser.sections()}
        if actual_entry_points != expected["entry_points"]:
            _fail("artifact_entry_points_mismatch")
        _verify_record(archive, names, dist_info_prefix + "RECORD")
        _verify_wheel_payload(archive, names, repository, commit, expected)


def _verify_record(archive: zipfile.ZipFile, names: list[str], record_name: str) -> None:
    try:
        rows = list(csv.reader(io.StringIO(archive.read(record_name).decode("utf-8"))))
    except (KeyError, UnicodeError, csv.Error):
        _fail("artifact_record_invalid")
    if any(len(row) != 3 for row in rows):
        _fail("artifact_record_invalid")
    records = {row[0]: (row[1], row[2]) for row in rows}
    if len(records) != len(rows) or set(records) != set(names):
        _fail("artifact_record_invalid")
    for name in names:
        digest, size = records[name]
        if name == record_name:
            if digest or size:
                _fail("artifact_record_invalid")
            continue
        body = archive.read(name)
        expected_digest = "sha256=" + base64.urlsafe_b64encode(
            hashlib.sha256(body).digest()).decode("ascii").rstrip("=")
        if digest != expected_digest or size != str(len(body)):
            _fail("artifact_record_invalid")


def _verify_wheel_payload(archive: zipfile.ZipFile, names: list[str],
                          repository: Path, commit: str, expected: dict) -> None:
    """Prove wheel payload exactly matches the package tree pinned for this role."""
    source_prefix = expected["source_prefix"]
    wheel_prefix = expected["wheel_prefix"]
    payload: dict[str, bytes] = {}
    source_exclusions = expected.get("source_exclusions", set())
    excluded_seen = set()
    try:
        entries = _git(repository, "ls-tree", "-r", "-z", commit, "--", source_prefix)
    except DeployError:
        _fail("artifact_payload_source_missing")
    source_dir_prefix = source_prefix.rstrip("/") + "/"
    found = 0
    for raw in entries.split(b"\0"):
        if not raw:
            continue
        try:
            metadata, raw_name = raw.split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split()
            source_name = raw_name.decode("utf-8", "strict")
        except (ValueError, UnicodeError):
            _fail("artifact_payload_source_invalid")
        if not source_name.startswith(source_dir_prefix) or mode != "100644" or kind != "blob":
            _fail("artifact_payload_source_invalid")
        if source_name in source_exclusions:
            excluded_seen.add(source_name)
            continue
        suffix = source_name[len(source_dir_prefix):]
        wheel_name = f"{wheel_prefix}/{suffix}"
        if wheel_name in payload:
            _fail("artifact_payload_source_invalid")
        if not re.fullmatch(r"[0-9a-f]{40,64}", object_id):
            _fail("artifact_payload_source_invalid")
        payload[wheel_name] = _git(repository, "cat-file", "blob", object_id)
        found += 1
    if found == 0 or excluded_seen != source_exclusions:
        _fail("artifact_payload_source_missing")
    try:
        dist_info_root = next(name.split("/", 1)[0] for name in names if ".dist-info/" in name)
        actual = {name: archive.read(name) for name in names
                  if not name.startswith(dist_info_root + "/")}
    except (StopIteration, KeyError, zipfile.BadZipFile):
        _fail("artifact_payload_invalid")
    if actual != payload:
        _fail("artifact_payload_source_mismatch")


def preflight_local(repository: Path, branch: str, commit: str, release: str,
                    files: list[str], artifact_manifest: Path, output: Path) -> dict:
    """Validate candidate provenance and exact package locally; never transfers it."""
    if not files or any(not isinstance(path, str) or not path.startswith("core/") for path in files):
        _fail("core_preflight_overlay_scope_invalid")
    _validate_source_ref(repository, branch, commit)
    artifacts = _validate_artifact_manifest(artifact_manifest)
    manifest = package_overlay(repository, commit, branch, release, files, output)
    archive_sha = _file_sha256(output)
    read_manifest, _ = _read_archive(output, archive_sha, release)
    if read_manifest != manifest:
        _fail("overlay_manifest_mismatch")
    return {"status": "local_preflight_ok", "source_branch": branch,
            "source_commit": commit, "release": release, "overlay_sha256": archive_sha,
            "overlay_files": manifest["files"], "artifacts": artifacts,
            "transfer_performed": False, "remote_staging_performed": False}


@contextlib.contextmanager
def _file_lock(path: Path, *, create: bool, blocking: bool = False):
    import fcntl
    flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
    if create:
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            _fail("deployment_lock_permissions_invalid")
        op = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, op)
        except BlockingIOError:
            _fail("deployment_busy")
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _run(*args: str) -> str:
    try:
        result = subprocess.run(args, check=True, text=True, capture_output=True, timeout=60)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        _fail("host_operation_failed")
    return result.stdout.strip()


def _healthy(url: str) -> bool:
    try:
        with urlopen(url, timeout=8) as response:
            return response.status == 200
    except Exception:
        return False


def _wait_health() -> bool:
    for _ in range(30):
        if all(_healthy(url) for url in (CORE_HEALTH, GATEWAY_HEALTH)):
            return True
        time.sleep(2)
    return False


def _backup_sqlite(backup: Path) -> list[dict[str, str]]:
    db_dir = backup / "sqlite"
    db_dir.mkdir(mode=0o700)
    rows = []
    for source in sorted(INSTANCE.iterdir()):
        if source.suffix not in {".sqlite", ".sqlite3", ".db"}:
            continue
        if source.is_symlink() or not source.is_file() or not re.fullmatch(r"[A-Za-z0-9._-]+", source.name):
            _fail("database_source_invalid")
        destination = db_dir / source.name
        try:
            with sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True, timeout=10) as src, \
                    sqlite3.connect(destination, timeout=10) as dst:
                src.backup(dst)
                integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
                fk_problem = dst.execute("PRAGMA foreign_key_check").fetchone()
            if integrity != "ok" or fk_problem is not None:
                _fail("database_backup_validation_failed")
            os.chmod(destination, 0o600)
            rows.append({"file": source.name, "sha256": _file_sha256(destination)})
        except sqlite3.Error:
            _fail("database_backup_failed")
    if not rows:
        _fail("database_backup_empty")
    return rows


def _protected_config_hashes() -> dict[str, str]:
    result = {}
    for name in ("plugins.json", "application-gateway.json"):
        path = INSTANCE / name
        if path.is_symlink() or not path.is_file():
            _fail("host_configuration_missing")
        result[name] = _file_sha256(path)
    return result


def _read_archive(path: Path, expected_sha: str, release: str | None = None) -> tuple[dict, dict[str, bytes]]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_ARCHIVE_BYTES:
        _fail("overlay_archive_invalid")
    digest = _sha256(path.read_bytes())
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha) or digest != expected_sha:
        _fail("overlay_archive_hash_mismatch")
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            if not members or len(members) > 51 or any(not m.isfile() for m in members):
                _fail("overlay_archive_member_invalid")
            names = [m.name for m in members]
            if len(names) != len(set(names)) or "overlay.json" not in names:
                _fail("overlay_archive_member_invalid")
            total = sum(m.size for m in members)
            if total > MAX_OVERLAY_BYTES:
                _fail("overlay_archive_too_large")
            raw_manifest = archive.extractfile("overlay.json").read()
            manifest = json.loads(raw_manifest)
            if (not isinstance(manifest, dict) or manifest.get("format") != 1
                    or (release is not None and manifest.get("release") != release)
                    or not SAFE_COMMIT.fullmatch(str(manifest.get("source_commit", "")))
                    or not SAFE_BRANCH.fullmatch(str(manifest.get("source_branch", "")))):
                _fail("overlay_manifest_invalid")
            expected = manifest.get("files")
            if not isinstance(expected, dict) or not expected or len(expected) > 50:
                _fail("overlay_manifest_invalid")
            expected_names = {"overlay.json"}
            data: dict[str, bytes] = {}
            for raw_rel, digest_value in expected.items():
                rel = _safe_relative(raw_rel)
                if rel != raw_rel or not re.fullmatch(r"[0-9a-f]{64}", str(digest_value)):
                    _fail("overlay_manifest_invalid")
                member_name = f"app/{rel}"
                expected_names.add(member_name)
                member = archive.getmember(member_name)
                body = archive.extractfile(member).read()
                if len(body) != member.size or _sha256(body) != digest_value:
                    _fail("overlay_file_hash_mismatch")
                data[rel] = body
            if set(names) != expected_names:
                _fail("overlay_archive_scope_mismatch")
            return manifest, data
    except (tarfile.TarError, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        _fail("overlay_archive_invalid")


def _audit(event: str, result: str, release: str) -> bool:
    sys.path.insert(0, str((ROOT / "current" / "app").resolve()))
    try:
        from core.local_auth import LocalAuthStore
        store = LocalAuthStore(INSTANCE / "standalone.sqlite3")
        store.emit_plugin_event(
            occurred_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            event=event,
            actor_ref=hashlib.sha256(b"47flare-core-release-helper").hexdigest(),
            result=result,
            stream="audit",
            source_plugin=None,
            category="administration",
            severity="info" if result == "applied" else "warning",
            account_ref=None,
            correlation_id=None,
            reason_code=None,
            metadata_json=json.dumps({"target": release, "feature": "core-release"},
                                     sort_keys=True, separators=(",", ":")),
        )
        return True
    except Exception:
        return False


def _plugin_snapshot() -> dict[str, object]:
    output = _run(str(VENV / "bin/python"), "/usr/local/sbin/47flare-plugin-status.py")
    try:
        raw = json.loads(output)
    except (TypeError, json.JSONDecodeError):
        _fail("plugin_composition_unavailable")
    if not isinstance(raw, list) or not raw:
        _fail("plugin_composition_not_ready")
    rows = []
    composition_ids = set()
    for row in raw:
        if not isinstance(row, dict):
            _fail("plugin_composition_not_ready")
        plugin, version = row.get("plugin"), row.get("version")
        desired, applied = row.get("desired"), row.get("applied")
        composition = row.get("composition_prefix", "")
        if (not isinstance(plugin, str) or not isinstance(version, str)
                or type(desired) is not bool or type(applied) is not bool
                or not desired or not applied or not isinstance(composition, str)):
            _fail("plugin_composition_not_ready")
        if not composition:
            _fail("plugin_composition_not_ready")
        rows.append((plugin, version, desired, applied))
        composition_ids.add(composition)
    if len({row[0] for row in rows}) != len(rows):
        _fail("plugin_composition_not_ready")
    # A fresh Core process creates a fresh composition UUID. Require one
    # coherent applied composition per observation, but compare plugin
    # identities/versions/states across a restart rather than requiring the
    # runtime UUID to survive it.
    if len(composition_ids) != 1:
        _fail("plugin_composition_not_ready")
    return {"plugins": tuple(sorted(rows)), "composition": next(iter(composition_ids))}


def preflight_host(expected_current: str, release_hint: str) -> dict:
    """Read-only host checks; locks are opened without create and released on return."""
    if os.geteuid() != 0 or not all(path.is_dir() and not path.is_symlink()
                                    for path in (ROOT, INSTANCE, RELEASES, PRIVATE_BACKUPS, VENV)):
        _fail("host_environment_invalid")
    if (not SAFE_NAME.fullmatch(expected_current)
            or not SAFE_NAME.fullmatch(release_hint)):
        _fail("preflight_arguments_invalid")
    current_link = ROOT / "current"
    rollback_link = ROOT / f"current-rollback-{release_hint}"
    candidate = RELEASES / release_hint
    with _file_lock(DEPLOY_LOCK, create=False):
        with _file_lock(OPERATIONS_LOCK, create=False):
            if not current_link.is_symlink():
                _fail("current_release_not_symlink")
            current = current_link.resolve(strict=True)
            if current.parent != RELEASES or current.name != expected_current or not current.is_dir():
                _fail("active_release_changed")
            if candidate.exists() or candidate.is_symlink() or rollback_link.exists() or rollback_link.is_symlink():
                _fail("release_or_rollback_reference_exists")

    backup_info = PRIVATE_BACKUPS.stat()
    if backup_info.st_uid != 0 or backup_info.st_mode & 0o077:
        _fail("backup_store_permissions_invalid")
    sqlite_bytes = 0
    for source in INSTANCE.iterdir():
        if source.suffix not in {".sqlite", ".sqlite3", ".db"}:
            continue
        if source.is_symlink() or not source.is_file():
            _fail("database_source_invalid")
        sqlite_bytes += source.stat().st_size
        wal = source.with_name(source.name + "-wal")
        if wal.exists() or wal.is_symlink():
            if wal.is_symlink() or not wal.is_file():
                _fail("database_source_invalid")
            sqlite_bytes += wal.stat().st_size
    if sqlite_bytes <= 0:
        _fail("database_backup_empty")
    required_bytes = sqlite_bytes + max(8 * 1024 * 1024, sqlite_bytes // 4)
    free_bytes = shutil.disk_usage(PRIVATE_BACKUPS).free
    if free_bytes < required_bytes:
        _fail("backup_capacity_insufficient")

    services = {service: _run("systemctl", "is-active", service) == "active"
                for service in REQUIRED_HEALTH_SERVICES}
    if not all(services.values()):
        _fail("managed_services_unhealthy")
    if not _healthy(CORE_HEALTH) or not _healthy(GATEWAY_HEALTH):
        _fail("core_or_gateway_health_failed")
    composition = _plugin_snapshot()
    return {"status": "host_preflight_ok", "current_release": current.name,
            "rollback_target_available": True, "deploy_lock_available": True,
            "operations_lock_available": True, "backup_capacity_available": True,
            "backup_required_bytes_estimate": required_bytes,
            "backup_free_bytes": free_bytes, "services_active": len(services),
            "plugin_count": len(composition["plugins"]), "core_health": True,
            "gateway_health": True, "writes_performed": False,
            "backup_created": False, "staging_created": False,
            "transfer_performed": False}


def _same_plugin_set(left: dict[str, object], right: dict[str, object]) -> bool:
    """Compare stable plugin state while allowing a new runtime composition ID."""
    return left.get("plugins") == right.get("plugins")


def _policy_writer():
    """Load the reviewed host policy writer from the active release only."""
    path = ROOT / "current" / "app" / "core" / "assistant_action_policy_config.py"
    if path.is_symlink() or not path.is_file():
        _fail("assistant_action_policy_writer_unavailable")
    resolved = path.resolve(strict=True)
    if resolved.parent != (ROOT / "current" / "app" / "core").resolve(strict=True):
        _fail("assistant_action_policy_writer_path_invalid")
    spec = importlib.util.spec_from_file_location("_host_assistant_action_policy_config", resolved)
    if spec is None or spec.loader is None:
        _fail("assistant_action_policy_writer_unavailable")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception:
        _fail("assistant_action_policy_writer_load_failed")
    return module


def _policy_recompose(baseline: dict[str, object], *, expected_config_sha256: str,
                      expected_action_rows: list[dict[str, str]]) -> bool:
    """Recompose through the promoter-owned service lifecycle and health gate."""
    started_after = time.time()
    try:
        _stop_services()
        _start_services()
        if not _promotion_healthy(started_after):
            _recover_services(time.time())
            return False
        current = _plugin_snapshot()
        if isinstance(baseline.get("plugins"), tuple) and not _same_plugin_set(current, baseline):
            _recover_services(time.time())
            return False
        if not _policy_runtime_snapshot_matches(
                expected_config_sha256, expected_action_rows, started_after):
            _recover_services(time.time())
            return False
        return True
    except Exception:
        _recover_services(time.time())
        return False


def _policy_change_precondition(expected_current: str) -> dict[str, object]:
    current_link = ROOT / "current"
    if not current_link.is_symlink():
        _fail("current_release_not_symlink")
    active = current_link.resolve(strict=True)
    if active.parent != RELEASES or active.name != expected_current:
        _fail("active_release_changed")
    if not _services_active() or not _healthy(CORE_HEALTH) or not _healthy(GATEWAY_HEALTH):
        _fail("predeploy_health_failed")
    snapshot = _plugin_snapshot()
    _require_policy_plugin_versions(snapshot)
    return snapshot


def _require_policy_plugin_versions(snapshot: dict[str, object]) -> None:
    rows = snapshot.get("plugins")
    if not isinstance(rows, tuple):
        _fail("assistant_action_policy_plugin_composition_invalid")
    versions = {row[0]: row[1] for row in rows
                if isinstance(row, tuple) and len(row) == 4}
    if any(versions.get(plugin) != version
           for plugin, version in EXPECTED_POLICY_PLUGIN_VERSIONS.items()):
        _fail("assistant_action_policy_plugin_versions_mismatch")


def _policy_rollback_precondition(expected_current: str) -> dict[str, object]:
    """Permit recovery while unhealthy, but retain release and composition checks."""
    current_link = ROOT / "current"
    if not current_link.is_symlink():
        _fail("current_release_not_symlink")
    active = current_link.resolve(strict=True)
    if active.parent != RELEASES or active.name != expected_current:
        _fail("active_release_changed")
    try:
        return _plugin_snapshot()
    except DeployError:
        # A failed composition must not prevent restoring the last known config.
        return {"plugins": None, "composition": None}


def _configured_action_policy_rows(raw: bytes) -> list[dict[str, str]]:
    try:
        config = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        _fail("assistant_action_policy_config_invalid")
    if not isinstance(config, dict) or config.get("format") != 1 \
            or not isinstance(config.get("plugins"), list):
        _fail("assistant_action_policy_config_invalid")
    rows = []
    for plugin in config["plugins"]:
        if not isinstance(plugin, dict):
            _fail("assistant_action_policy_config_invalid")
        for policy in plugin.get("resource_authorization_policies", []):
            if not isinstance(policy, dict) or not isinstance(policy.get("operations"), dict):
                _fail("assistant_action_policy_config_invalid")
            for operation in policy["operations"].values():
                if not isinstance(operation, dict):
                    _fail("assistant_action_policy_config_invalid")
                versions = operation.get("assistant_action_versions", {})
                revisions = operation.get("assistant_action_policy_revisions", {})
                bindings = operation.get("assistant_action_target_bindings", {})
                if not all(isinstance(value, dict) for value in (versions, revisions, bindings)):
                    _fail("assistant_action_policy_config_invalid")
                for action_id, version in versions.items():
                    revision = revisions.get(action_id)
                    if (not isinstance(action_id, str) or not isinstance(version, str)
                            or not isinstance(revision, str) or not revision
                            or action_id not in bindings):
                        _fail("assistant_action_policy_config_invalid")
                    rows.append({"action_id": action_id, "version": version,
                                 "revision": revision})
    rows.sort(key=lambda item: item["action_id"])
    if len({item["action_id"] for item in rows}) != len(rows):
        _fail("assistant_action_policy_config_invalid")
    return rows


def _read_policy_runtime_snapshot(role: str) -> dict:
    if pwd is None:
        _fail("assistant_action_policy_snapshot_unavailable")
    path = INSTANCE / f"assistant-action-policy-status-{role}.json"
    if path.is_symlink() or not path.is_file():
        _fail("assistant_action_policy_runtime_snapshot_missing")
    fd = _open_private_file(path, os.O_RDONLY)
    try:
        info = os.fstat(fd)
        expected_uid = pwd.getpwnam("flarecore").pw_uid
        if stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != expected_uid:
            _fail("assistant_action_policy_runtime_snapshot_permissions_invalid")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(128 * 1024 + 1)
    finally:
        os.close(fd)
    if len(raw) > 128 * 1024:
        _fail("assistant_action_policy_runtime_snapshot_too_large")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        _fail("assistant_action_policy_runtime_snapshot_invalid")
    if (not isinstance(value, dict) or set(value) != {
            "format", "role", "generated_at", "pid", "config_sha256", "actions"}
            or value.get("format") != 1 or value.get("role") != role
            or type(value.get("generated_at")) not in (int, float)
            or type(value.get("pid")) is not int or value.get("pid") <= 1
            or not SAFE_SHA256.fullmatch(value.get("config_sha256", ""))
            or not isinstance(value.get("actions"), list)):
        _fail("assistant_action_policy_runtime_snapshot_invalid")
    return value


def _policy_runtime_snapshot_matches(expected_config_sha256: str,
                                    expected_action_rows: list[dict[str, str]],
                                    started_after: float | None = None) -> bool:
    try:
        snapshots = [_read_policy_runtime_snapshot(role) for role in ("core", "worker")]
    except Exception:
        return False
    for snapshot in snapshots:
        if (snapshot["config_sha256"] != expected_config_sha256
                or snapshot["actions"] != expected_action_rows
                or (started_after is not None
                    and snapshot["generated_at"] < started_after)):
            return False
    for role, service in zip(("core", "worker"), SERVICES[:2]):
        try:
            raw_pid = _run("systemctl", "show", "--property=MainPID", "--value", service)
            if not raw_pid.isdigit() or int(raw_pid) != snapshots[0 if role == "core" else 1]["pid"]:
                return False
        except Exception:
            return False
    return True


def policy_plan(expected_current: str) -> dict:
    if os.geteuid() != 0 or not SAFE_NAME.fullmatch(expected_current):
        _fail("policy_plan_arguments_invalid")
    writer = _policy_writer()
    with _file_lock(DEPLOY_LOCK, create=False):
        with _file_lock(OPERATIONS_LOCK, create=False):
            baseline = _policy_change_precondition(expected_current)
            raw, _ = writer._read_config(INSTANCE / "plugins.json", expected_owner_uid=0)
            candidate, actions = writer.prepare_candidate(raw)
            current_rows = _configured_action_policy_rows(raw)
            if not _policy_runtime_snapshot_matches(_sha256(raw), current_rows,
                                                    time.time() - 300):
                _fail("assistant_action_policy_runtime_snapshot_mismatch")
            return {"status": "policy_plan_ready", "current_release": expected_current,
                    "current_config_sha256": _sha256(raw),
                    "candidate_config_sha256": _sha256(candidate),
                    "actions": list(actions), "loaded_action_policies": current_rows,
                    "plugin_versions": {name: version for name, version
                                        in EXPECTED_POLICY_PLUGIN_VERSIONS.items()},
                    "writes_performed": False,
                    "services_changed": False}


def policy_apply(expected_current: str, expected_config_sha256: str,
                 expected_candidate_sha256: str) -> dict:
    if (os.geteuid() != 0 or not SAFE_NAME.fullmatch(expected_current)
            or not SAFE_SHA256.fullmatch(expected_config_sha256)
            or not SAFE_SHA256.fullmatch(expected_candidate_sha256)):
        _fail("policy_apply_arguments_invalid")
    writer = _policy_writer()
    with _file_lock(DEPLOY_LOCK, create=False):
        with _file_lock(OPERATIONS_LOCK, create=False):
            baseline = _policy_change_precondition(expected_current)
            current_raw, _ = writer._read_config(
                INSTANCE / "plugins.json", expected_owner_uid=0)
            candidate_raw, _ = writer.prepare_candidate(current_raw)
            if (_sha256(candidate_raw) != expected_candidate_sha256
                    or _sha256(current_raw) != expected_config_sha256):
                _fail("assistant_action_policy_candidate_changed")
            previous_rows = _configured_action_policy_rows(current_raw)
            candidate_rows = _configured_action_policy_rows(candidate_raw)
            try:
                result = writer.apply_config(
                    INSTANCE / "plugins.json", PRIVATE_BACKUPS, ROOT / "private-logs" /
                    "assistant-action-policy-config.jsonl", DEPLOY_LOCK, OPERATIONS_LOCK,
                    expected_config_sha256, expected_owner_uid=0,
                    expected_candidate_sha256=expected_candidate_sha256,
                    locks_held=True)
            except Exception:
                _audit("assistant_action_policy_apply", "failed", expected_current)
                _fail("assistant_action_policy_apply_failed")
            if result.get("status") not in {"applied", "already_applied"}:
                _fail("assistant_action_policy_apply_result_invalid")
            if not _policy_recompose(
                    baseline, expected_config_sha256=expected_candidate_sha256,
                    expected_action_rows=candidate_rows):
                if result["status"] == "applied":
                    try:
                        writer.rollback_config(
                            INSTANCE / "plugins.json", PRIVATE_BACKUPS, ROOT / "private-logs" /
                            "assistant-action-policy-config.jsonl", DEPLOY_LOCK, OPERATIONS_LOCK,
                            result["backup_id"], result["config_sha256"],
                            result["backup_sha256"], expected_owner_uid=0, locks_held=True)
                    except Exception:
                        _recover_services(time.time())
                        _fail("assistant_action_policy_recovery_failed")
                    if not _policy_recompose(
                            baseline, expected_config_sha256=expected_config_sha256,
                            expected_action_rows=previous_rows):
                        _fail("assistant_action_policy_recovery_failed")
                    _fail("assistant_action_policy_recompose_failed_rolled_back")
                if not _policy_recompose(
                        baseline, expected_config_sha256=expected_candidate_sha256,
                        expected_action_rows=candidate_rows):
                    _fail("assistant_action_policy_recovery_failed")
    return {"status": result["status"], "config_sha256": result["config_sha256"],
            "backup_id": result.get("backup_id"),
            "backup_sha256": result.get("backup_sha256"),
            "actions": result.get("actions"),
            "core_health": True, "gateway_health": True,
            "composition_unchanged": True, "durable_audit_recorded": True}


def policy_rollback(expected_current: str, backup_id: str,
                    expected_config_sha256: str,
                    expected_backup_sha256: str) -> dict:
    if (os.geteuid() != 0 or not SAFE_NAME.fullmatch(expected_current)
            or not SAFE_SHA256.fullmatch(expected_config_sha256)
            or not SAFE_SHA256.fullmatch(expected_backup_sha256)):
        _fail("policy_rollback_arguments_invalid")
    writer = _policy_writer()
    with _file_lock(DEPLOY_LOCK, create=False):
        with _file_lock(OPERATIONS_LOCK, create=False):
            baseline = _policy_rollback_precondition(expected_current)
            current_raw, _ = writer._read_config(
                INSTANCE / "plugins.json", expected_owner_uid=0)
            manifest, backup_raw = writer._backup_manifest(
                PRIVATE_BACKUPS, backup_id, uid=0)
            if (_sha256(current_raw) != expected_config_sha256
                    or _sha256(backup_raw) != expected_backup_sha256):
                _fail("assistant_action_policy_rollback_precondition_failed")
            backup_rows = _configured_action_policy_rows(backup_raw)
            try:
                result = writer.rollback_config(
                    INSTANCE / "plugins.json", PRIVATE_BACKUPS, ROOT / "private-logs" /
                    "assistant-action-policy-config.jsonl", DEPLOY_LOCK, OPERATIONS_LOCK,
                    backup_id, expected_config_sha256, expected_backup_sha256,
                    expected_owner_uid=0, locks_held=True)
            except Exception:
                _audit("assistant_action_policy_rollback", "failed", expected_current)
                _fail("assistant_action_policy_rollback_failed")
            if result.get("status") not in {"rolled_back", "already_rolled_back"}:
                _fail("assistant_action_policy_rollback_result_invalid")
            if not _policy_recompose(
                    baseline, expected_config_sha256=expected_backup_sha256,
                    expected_action_rows=backup_rows):
                stopped = _stop_services_fail_closed()
                _audit("assistant_action_policy_rollback", "failed_services_stopped"
                       if stopped else "failed_services_may_be_active", expected_current)
                _fail("assistant_action_policy_rollback_failed_services_stopped"
                      if stopped else "assistant_action_policy_rollback_failed_services_may_be_active")
    return {"status": result["status"], "config_sha256": result["config_sha256"],
            "core_health": True, "gateway_health": True,
            "composition_unchanged": True, "durable_audit_recorded": True}


def _set_current(target: Path) -> None:
    temporary = ROOT / f".current-next-{os.getpid()}"
    if temporary.exists() or temporary.is_symlink():
        _fail("current_temp_exists")
    os.symlink(str(target), temporary)
    os.replace(temporary, ROOT / "current")


def _stop_services() -> None:
    """Stop dependent services first; the Gateway Host is part of Core."""
    for service in reversed(SERVICES):
        _run("systemctl", "stop", service)


def _stop_services_fail_closed() -> bool:
    """Attempt every managed stop and report only if all commands succeeded."""
    stopped = True
    for service in reversed(SERVICES):
        try:
            _run("systemctl", "stop", service)
        except Exception:
            stopped = False
    return stopped


def _start_services() -> None:
    """Start Core before its worker and the dependent Gateway Host."""
    for service in SERVICES:
        _run("systemctl", "start", service)


def _recover_services(started_after: float) -> bool:
    """Best-effort full recovery, followed by the same promotion health gate."""
    try:
        for service in reversed(SERVICES):
            subprocess.run(("systemctl", "stop", service), check=True,
                           capture_output=True, timeout=30)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False
    # systemd's start-limit-hit survives stop/start. Clear only the three
    # services owned by this promoter before attempting recovery.
    try:
        _run("systemctl", "reset-failed", *SERVICES)
    except DeployError:
        return False
    for service in SERVICES:
        try:
            _run("systemctl", "start", service)
        except DeployError:
            return False
    return _promotion_healthy(started_after)


def _services_active() -> bool:
    # The proxy is independently operated: require it for the Gateway health
    # path, but do not stop/restart it as part of a Core code promotion.
    return all(_run("systemctl", "is-active", service) == "active"
               for service in REQUIRED_HEALTH_SERVICES)


def _promotion_healthy(started_after: float) -> bool:
    for _ in range(60):
        if _services_active() and all(_healthy(url) for url in (CORE_HEALTH, GATEWAY_HEALTH)):
            path = INSTANCE / "plugin-events.sqlite3"
            try:
                with sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5) as db:
                    row = db.execute(
                        "SELECT value,changed_at FROM core_notification_config WHERE key='worker_state'"
                    ).fetchone()
                if row and row[0] == "ok" and float(row[1]) >= started_after \
                        and time.time() - float(row[1]) <= 300:
                    return True
            except (sqlite3.Error, TypeError, ValueError, OSError):
                pass
        time.sleep(2)
    return False


def promote(archive: Path, archive_sha: str, expected_current: str) -> dict:
    if os.geteuid() != 0 or not all(path.is_dir() for path in (ROOT, INSTANCE, RELEASES, PRIVATE_BACKUPS, STAGING, VENV)):
        _fail("host_environment_invalid")
    if not SAFE_NAME.fullmatch(expected_current):
        _fail("expected_release_invalid")
    with _file_lock(DEPLOY_LOCK, create=False):
        current_link = ROOT / "current"
        if not current_link.is_symlink():
            _fail("current_release_not_symlink")
        previous = current_link.resolve(strict=True)
        if previous.parent != RELEASES or previous.name != expected_current:
            _fail("active_release_changed")
        if not _services_active():
            _fail("services_not_active")
        if not _healthy(CORE_HEALTH) or not _healthy(GATEWAY_HEALTH):
            _fail("predeploy_health_failed")
        composition_before = _plugin_snapshot()

        manifest, overlay = _read_archive(archive, archive_sha)
        release_hint = manifest["release"]
        if not SAFE_NAME.fullmatch(release_hint) or release_hint == expected_current:
            _fail("release_name_invalid")
        manifest, overlay = _read_archive(archive, archive_sha, release_hint)
        candidate = RELEASES / release_hint
        if candidate.exists() or candidate.is_symlink():
            _fail("release_already_exists")
        rollback_link = ROOT / f"current-rollback-{release_hint}"
        if rollback_link.exists() or rollback_link.is_symlink():
            _fail("rollback_reference_exists")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = PRIVATE_BACKUPS / f"core-{release_hint}-{stamp}"
        backup.mkdir(mode=0o700)
        os.chmod(backup, 0o700)
        db_rows = _backup_sqlite(backup)
        protected_config_hashes = _protected_config_hashes()
        (backup / "promotion.json").write_text(json.dumps({
            "format": 1, "release": release_hint, "previous_release": previous.name,
            "source_commit": manifest["source_commit"], "source_branch": manifest["source_branch"],
            "promoter_helper_sha256": _file_sha256(Path(__file__)),
            "files": sorted(manifest["files"]), "sqlite": db_rows,
            "protected_config_sha256": protected_config_hashes,
        }, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        os.chmod(backup / "promotion.json", 0o600)

        shutil.copytree(previous, candidate, symlinks=True)
        app_root = candidate / "app"
        for rel, body in overlay.items():
            target = app_root.joinpath(*PurePosixPath(rel).parts)
            parent = target.parent
            if not parent.is_dir() or any(part.is_symlink() for part in [parent, *parent.parents] if part != app_root.parent):
                # Missing intermediate directories are permitted, but symlinks are not.
                cursor = app_root
                for part in PurePosixPath(rel).parts[:-1]:
                    cursor = cursor / part
                    if cursor.is_symlink():
                        _fail("overlay_target_symlink")
                    cursor.mkdir(exist_ok=True)
            if target.is_symlink() or (target.exists() and not target.is_file()):
                _fail("overlay_target_not_regular")
            target.write_bytes(body)
            os.chmod(target, 0o644)

        created = datetime.now(timezone.utc).isoformat(timespec="seconds")
        release_info = {"release": release_hint, "base": previous.name,
                        "source_commit": manifest["source_commit"],
                        "overlay_sha256": archive_sha,
                        "promoter_helper_sha256": _file_sha256(Path(__file__)),
                        "scope": sorted(manifest["files"])}
        (candidate / "RELEASE.json").write_text(json.dumps(release_info, sort_keys=True) + "\n", encoding="utf-8")
        deploy_info = {"format": 1, "release": release_hint, "base_release": previous.name,
                       "source_branch": manifest["source_branch"],
                       "source_commit": manifest["source_commit"], "created_utc": created,
                       "promoter_helper_sha256": _file_sha256(Path(__file__)),
                       "changed_files": {f"app/{name}": _sha256(body)
                                         for name, body in sorted(overlay.items())}}
        (candidate / "deployment-manifest.json").write_text(
            json.dumps(deploy_info, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        for metadata in (candidate / "RELEASE.json", candidate / "deployment-manifest.json"):
            os.chmod(metadata, 0o644)

        switched = False
        services_stopped = False
        try:
            with _file_lock(OPERATIONS_LOCK, create=False):
                if current_link.resolve(strict=True) != previous:
                    _fail("active_release_changed")
                if not _same_plugin_set(_plugin_snapshot(), composition_before):
                    _fail("plugin_composition_changed")
                if _protected_config_hashes() != protected_config_hashes:
                    _fail("host_configuration_changed")
                # Mark before the first stop: a later stop can fail after an
                # earlier dependency has already been stopped.
                services_stopped = True
                _stop_services()
                os.symlink(str(previous), ROOT / f".rollback-next-{os.getpid()}")
                os.replace(ROOT / f".rollback-next-{os.getpid()}", rollback_link)
                _set_current(candidate)
                switched = True
            started_after = time.time()
            _start_services()
            if not _promotion_healthy(started_after):
                _fail("postdeploy_health_failed")
            if not _same_plugin_set(_plugin_snapshot(), composition_before):
                _fail("plugin_composition_changed")
            if _protected_config_hashes() != protected_config_hashes:
                _fail("host_configuration_changed")
            if not _audit("core_release_promoted", "applied", release_hint):
                _fail("promotion_audit_failed")
        except BaseException:
            if switched or services_stopped:
                recovery_started_after = time.time()
                if current_link.resolve(strict=False) == candidate:
                    _set_current(previous)
                recovered = _recover_services(recovery_started_after)
                if not recovered:
                    _audit("core_release_rollback", "recovery_failed", release_hint)
                    raise DeployError("promotion_recovery_failed")
            _audit("core_release_rollback" if switched else "core_release_promotion_failed",
                   "failed", release_hint)
            raise

        return {"status": "promoted", "release": release_hint,
                "previous_release": previous.name, "backup": str(backup),
                "rollback_link": str(rollback_link), "source_commit": manifest["source_commit"],
                "files": sorted(manifest["files"]), "core_health": True,
                "gateway_health": True, "worker_heartbeat": True, "audit_recorded": True}


def rollback(expected_current: str, target_release: str) -> dict:
    if os.geteuid() != 0 or not all(path.is_dir() for path in (ROOT, INSTANCE, RELEASES, VENV)):
        _fail("host_environment_invalid")
    if not SAFE_NAME.fullmatch(expected_current) or not SAFE_NAME.fullmatch(target_release):
        _fail("rollback_release_invalid")
    with _file_lock(DEPLOY_LOCK, create=False):
        current_link = ROOT / "current"
        if not current_link.is_symlink():
            _fail("current_release_not_symlink")
        failed_release = current_link.resolve(strict=True)
        target = RELEASES / target_release
        if failed_release.parent != RELEASES or failed_release.name != expected_current:
            _fail("active_release_changed")
        if target.is_symlink() or not target.is_dir():
            _fail("rollback_target_invalid")
        # Rollback is also the recovery path for a failed promotion where one
        # of the managed units (including Gateway Host) did not come back.
        composition_before = _plugin_snapshot()
        services_stopped = False
        try:
            with _file_lock(OPERATIONS_LOCK, create=False):
                if current_link.resolve(strict=True) != failed_release:
                    _fail("active_release_changed")
                services_stopped = True
                _stop_services()
                _set_current(target)
            started_after = time.time()
            _start_services()
            if not _promotion_healthy(started_after):
                _fail("rollback_health_failed")
            if not _same_plugin_set(_plugin_snapshot(), composition_before):
                _fail("plugin_composition_changed")
            if not _audit("core_release_rollback", "applied", target_release):
                _fail("rollback_audit_failed")
        except BaseException:
            if services_stopped:
                recovery_started_after = time.time()
                if current_link.resolve(strict=False) == target:
                    _set_current(failed_release)
                recovered = _recover_services(recovery_started_after)
                if not recovered:
                    _audit("core_release_rollback_failed", "recovery_failed", expected_current)
                    raise DeployError("rollback_recovery_failed")
            _audit("core_release_rollback_failed", "failed", expected_current)
            raise
        return {"status": "rolled_back", "release": target_release,
                "previous_release": failed_release.name, "core_health": True,
                "gateway_health": True, "worker_heartbeat": True, "audit_recorded": True}


def install_self(source: Path, expected_sha: str) -> dict:
    if os.geteuid() != 0 or source.is_symlink() or not source.is_file():
        _fail("helper_install_source_invalid")
    body = source.read_bytes()
    if _sha256(body) != expected_sha or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        _fail("helper_hash_mismatch")
    destination = Path("/usr/local/sbin/47flare-core-release-promote.py")
    if destination.exists() or destination.is_symlink():
        if destination.is_symlink() or not destination.is_file():
            _fail("helper_install_target_invalid")
        backup = PRIVATE_BACKUPS / "core-release-helper-previous.py"
        if not backup.exists():
            shutil.copy2(destination, backup)
            os.chown(backup, 0, 0)
            os.chmod(backup, 0o600)
    temporary = destination.with_name(destination.name + f".new-{os.getpid()}")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    with os.fdopen(fd, "wb") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    os.chown(temporary, 0, 0)
    os.chmod(temporary, 0o700)
    os.replace(temporary, destination)
    return {"status": "helper_installed", "sha256": expected_sha}


def _firewall_file_map() -> dict[str, tuple[Path, str, int]]:
    return FIREWALL_TARGETS


def stage_firewall_file(name: str) -> dict:
    if os.geteuid() != 0 or name not in _firewall_file_map():
        _fail("firewall_profile_stage_name_invalid")
    body = sys.stdin.buffer.read(1024 * 1024 + 1)
    _target, expected_sha, _mode = _firewall_file_map()[name]
    if len(body) > 1024 * 1024 or _sha256(body) != expected_sha:
        _fail("firewall_profile_candidate_hash_mismatch")
    _check_path_chain(STAGING, directory=True)
    parent = STAGING.stat(follow_symlinks=False)
    if parent.st_uid != 0 or parent.st_gid != 0 or stat.S_IMODE(parent.st_mode) & 0o022:
        _fail("firewall_profile_stage_parent_invalid")
    if FIREWALL_STAGE.is_symlink():
        _fail("firewall_profile_stage_invalid")
    if not FIREWALL_STAGE.exists():
        FIREWALL_STAGE.mkdir(mode=0o700)
        os.chown(FIREWALL_STAGE, 0, 0)
        os.chmod(FIREWALL_STAGE, 0o700)
        _fsync_directory(STAGING)
    _check_path_chain(FIREWALL_STAGE, directory=True)
    stage_info = FIREWALL_STAGE.stat(follow_symlinks=False)
    if stage_info.st_uid != 0 or stage_info.st_gid != 0 or stat.S_IMODE(stage_info.st_mode) != 0o700:
        _fail("firewall_profile_stage_invalid")
    destination = FIREWALL_STAGE / name
    _atomic_host_file(destination, body, uid=0, gid=0, mode=0o600)
    verified, info = _read_host_regular(destination)
    if (_sha256(verified) != expected_sha or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600):
        _fail("firewall_profile_stage_verification_failed")
    return {"status": "firewall_file_staged", "name": name, "sha256": expected_sha}


def _check_path_chain(path: Path, *, directory: bool = False) -> None:
    """Reject symlinks in fixed host paths before opening or replacing files."""
    path = path.absolute()
    cursor = Path(path.anchor)
    parts = path.parts[1:] if path.anchor else path.parts
    for index, part in enumerate(parts):
        cursor = cursor / part
        try:
            info = cursor.lstat()
        except FileNotFoundError:
            if directory or index < len(parts) - 1:
                _fail("firewall_profile_path_missing")
            return
        if stat.S_ISLNK(info.st_mode):
            _fail("firewall_profile_path_symlink")
        if index < len(parts) - 1 or directory:
            if not stat.S_ISDIR(info.st_mode):
                _fail("firewall_profile_path_not_directory")
            mode = stat.S_IMODE(info.st_mode)
            if info.st_uid != 0 or (mode & 0o022 and not (mode & stat.S_ISVTX)):
                _fail("firewall_profile_directory_ownership_invalid")


def _read_host_regular(path: Path, *, max_bytes: int = 1024 * 1024) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        _fail("firewall_profile_file_open_failed")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            _fail("firewall_profile_file_invalid")
        chunks = []
        remaining = max_bytes + 1
        while remaining:
            part = os.read(fd, min(65536, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        body = b"".join(chunks)
        if len(body) > max_bytes:
            _fail("firewall_profile_file_too_large")
        return body, info
    finally:
        os.close(fd)


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _firewall_service_pids() -> tuple[str, str]:
    values = []
    for service in ("47flare-core-standalone.service", "47flare-mission-control-mcp.service"):
        output = _run("systemctl", "show", "--property=MainPID", "--value", service)
        if not output.isdigit() or int(output) <= 0:
            _fail("firewall_profile_required_service_inactive")
        values.append(output)
    return values[0], values[1]


def _systemd_property(unit: str, property_name: str) -> str:
    return _run("systemctl", "show", f"--property={property_name}", "--value", unit)


def _timespan_seconds(value: str) -> float:
    match = re.fullmatch(r"(?:(\d+)min\s+)?([\d.]+)s", value.strip())
    if not match:
        _fail("firewall_profile_systemd_timeout_invalid")
    return int(match.group(1) or 0) * 60 + float(match.group(2))


def _verify_systemd_effective() -> None:
    mcp = "47flare-mission-control-mcp.service"
    core = "47flare-core-standalone.service"
    firewall = "47flare-core-standalone-firewall.service"
    after = set(_systemd_property(mcp, "After").split())
    requires = set(_systemd_property(mcp, "Requires").split())
    binds = set(_systemd_property(mcp, "BindsTo").split())
    part_of = set(_systemd_property(mcp, "PartOf").split())
    if firewall not in after or firewall not in requires or firewall not in binds or firewall not in part_of:
        _fail("firewall_profile_systemd_mcp_order_invalid")
    if core not in after:
        _fail("firewall_profile_systemd_core_order_invalid")
    core_after = set(_systemd_property(core, "After").split())
    core_requires = set(_systemd_property(core, "Requires").split())
    if firewall not in core_after or firewall not in core_requires:
        _fail("firewall_profile_systemd_core_firewall_order_invalid")
    if _timespan_seconds(_systemd_property(mcp, "TimeoutStartUSec")) < 90:
        _fail("firewall_profile_systemd_timeout_too_short")
    exec_post = _systemd_property(mcp, "ExecStartPost")
    if "mission-control-mcp-healthcheck" not in exec_post:
        _fail("firewall_profile_systemd_healthcheck_missing")
    firewall_before = set(_systemd_property(firewall, "Before").split())
    firewall_reload = _systemd_property(firewall, "ExecReload")
    firewall_stop = _systemd_property(firewall, "ExecStop")
    if "47flare-core-standalone.service" not in firewall_before:
        _fail("firewall_profile_systemd_firewall_order_invalid")
    if ("47flare-core-standalone-firewall-apply" not in firewall_reload
            or firewall_stop not in ("", "[]", "-")):
        _fail("firewall_profile_systemd_firewall_reload_invalid")


def _verify_firewall_live_rules() -> None:
    output = _run("/usr/sbin/nft", "list", "chain", "inet", "g63_core_standalone", "lan_guard")
    required = (
        r"meta nfproto ipv6 tcp dport 22 counter(?: packets \d+ bytes \d+)? drop",
        r'iifname "lo" ip saddr 192\.168\.1\.100 ip daddr 192\.168\.1\.100 tcp dport 18771 counter(?: packets \d+ bytes \d+)? accept',
        r'iifname "eth1" ip daddr 192\.168\.1\.100 ip saddr 192\.168\.1\.101 tcp dport 18770 counter(?: packets \d+ bytes \d+)? accept',
        r'ip daddr 192\.168\.1\.100 tcp dport 18770 counter(?: packets \d+ bytes \d+)? drop',
        r'iifname "eth1" ip daddr 192\.168\.1\.100 ip saddr 192\.168\.1\.101 tcp dport 18771 counter(?: packets \d+ bytes \d+)? accept',
        r'ip daddr 192\.168\.1\.100 tcp dport 18771 counter(?: packets \d+ bytes \d+)? drop',
        r'iifname "eth1" ip daddr 192\.168\.1\.100 ip saddr 192\.168\.1\.101 tcp dport 8766 counter(?: packets \d+ bytes \d+)? accept',
        r'ip daddr 192\.168\.1\.100 tcp dport 8766 counter(?: packets \d+ bytes \d+)? drop',
    )
    positions = {}
    for pattern in required:
        matches = list(re.finditer(pattern, output))
        if len(matches) != 1:
            _fail("firewall_profile_live_rule_mismatch")
        positions[pattern] = matches[0].start()
    loopback_accept = r'iifname "lo" .*tcp dport 18771 counter(?: packets \d+ bytes \d+)? accept'
    loopback_matches = list(re.finditer(loopback_accept, output))
    if len(loopback_matches) != 1:
        _fail("firewall_profile_loopback_rule_mismatch")
    if loopback_matches[0].start() >= positions[required[5]]:
        _fail("firewall_profile_loopback_rule_order_mismatch")
    for accept_index, drop_index in ((2, 3), (4, 5), (6, 7)):
        if positions[required[accept_index]] >= positions[required[drop_index]]:
            _fail("firewall_profile_external_rule_order_mismatch")


def _verify_mcp_local_health() -> None:
    request = Request(
        "http://192.168.1.100:18771/mcp", method="GET",
        headers={"Host": "mc.47flare.com", "Origin": "https://mc.47flare.com"},
    )
    try:
        with urlopen(request, timeout=3.0) as response:
            status = response.status
            challenge = response.headers.get("WWW-Authenticate", "")
    except HTTPError as exc:
        status = exc.code
        challenge = exc.headers.get("WWW-Authenticate", "")
    except Exception:
        _fail("firewall_profile_mcp_probe_failed")
    expected_metadata = 'resource_metadata="https://mc.47flare.com/.well-known/oauth-protected-resource/mcp"'
    if status != 401 or expected_metadata not in challenge:
        _fail("firewall_profile_mcp_probe_unexpected")


def _atomic_host_file(path: Path, body: bytes, *, uid: int, gid: int, mode: int) -> None:
    _check_path_chain(path.parent, directory=True)
    temporary = path.with_name(f".{path.name}.new-{os.getpid()}-{secrets.token_hex(6)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, uid, gid)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _save_firewall_backup(backup: Path) -> dict:
    backup.mkdir(mode=0o700)
    os.chown(backup, 0, 0)
    os.chmod(backup, 0o700)
    _fsync_directory(PRIVATE_BACKUPS)
    files_dir = backup / "files"
    files_dir.mkdir(mode=0o700)
    os.chown(files_dir, 0, 0)
    os.chmod(files_dir, 0o700)
    _fsync_directory(backup)
    entries = {}
    for name, (target, _approved_sha, _candidate_mode) in _firewall_file_map().items():
        _check_path_chain(target)
        try:
            target_info = target.lstat()
        except FileNotFoundError:
            entries[name] = {"exists": False}
            continue
        if not stat.S_ISREG(target_info.st_mode):
            _fail("firewall_profile_target_invalid")
        body, info = _read_host_regular(target)
        if (info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) & 0o022):
            _fail("firewall_profile_target_invalid")
        saved = files_dir / name
        _atomic_host_file(saved, body, uid=0, gid=0, mode=0o600)
        entries[name] = {"exists": True, "sha256": _sha256(body), "uid": info.st_uid, "gid": info.st_gid,
                         "mode": stat.S_IMODE(info.st_mode)}
    manifest = {"format": 2, "profile": FIREWALL_PROFILE_ID,
                "files": entries, "created_utc": datetime.now(timezone.utc).isoformat()}
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    _atomic_host_file(backup / "manifest.json", body, uid=0, gid=0, mode=0o600)
    return manifest


def _restore_firewall_backup(backup: Path, manifest: dict) -> None:
    if (manifest.get("format") != 2 or manifest.get("profile") != FIREWALL_PROFILE_ID
            or set(manifest.get("files", {})) != set(_firewall_file_map())):
        _fail("firewall_profile_backup_invalid")
    files_dir = backup / "files"
    _check_path_chain(files_dir, directory=True)
    if files_dir.stat().st_uid != 0 or stat.S_IMODE(files_dir.stat().st_mode) != 0o700:
        _fail("firewall_profile_backup_invalid")
    for name, (target, _approved_sha, _candidate_mode) in _firewall_file_map().items():
        item = manifest["files"].get(name)
        if not isinstance(item, dict) or not isinstance(item.get("exists"), bool):
            _fail("firewall_profile_backup_invalid")
        _check_path_chain(target)
        if not item["exists"]:
            if set(item) != {"exists"}:
                _fail("firewall_profile_backup_invalid")
            try:
                current_info = target.lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(current_info.st_mode) or current_info.st_uid != 0
                    or current_info.st_gid != 0):
                _fail("firewall_profile_backup_restore_mismatch")
            current, _ = _read_host_regular(target)
            if _sha256(current) != _approved_sha:
                _fail("firewall_profile_backup_restore_mismatch")
            target.unlink()
            _fsync_directory(target.parent)
            continue
        if (set(item) != {"exists", "sha256", "uid", "gid", "mode"}
                or not SAFE_SHA256.fullmatch(item["sha256"])
                or any(not isinstance(item[field], int) for field in ("uid", "gid", "mode"))):
            _fail("firewall_profile_backup_invalid")
        saved = files_dir / name
        _check_path_chain(saved)
        saved_info = saved.stat(follow_symlinks=False)
        if (not stat.S_ISREG(saved_info.st_mode) or saved_info.st_uid != 0 or saved_info.st_gid != 0
                or stat.S_IMODE(saved_info.st_mode) != 0o600):
            _fail("firewall_profile_backup_invalid")
        body, _saved_info = _read_host_regular(saved)
        if _sha256(body) != item["sha256"]:
            _fail("firewall_profile_backup_hash_mismatch")
        _atomic_host_file(target, body, uid=item["uid"], gid=item["gid"], mode=item["mode"])
        restored, restored_info = _read_host_regular(target)
        if (_sha256(restored) != item["sha256"] or restored_info.st_uid != item["uid"]
                or restored_info.st_gid != item["gid"]
                or stat.S_IMODE(restored_info.st_mode) != item["mode"]):
            _fail("firewall_profile_backup_restore_mismatch")


def _verify_firewall_files(candidate: dict[str, bytes]) -> None:
    for name, (target, expected_sha, mode) in _firewall_file_map().items():
        _check_path_chain(target)
        body, info = _read_host_regular(target)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != mode
                or _sha256(body) != expected_sha
                or _sha256(candidate[name]) != expected_sha):
            _fail("firewall_profile_installed_file_mismatch")


def _reload_firewall_no_restart(expected_pids: tuple[str, str]) -> None:
    _run("systemctl", "daemon-reload")
    _verify_systemd_effective()
    _run("systemctl", "reload", "47flare-core-standalone-firewall.service")
    _run("systemctl", "is-active", "--quiet", "47flare-core-standalone-firewall.service")
    _verify_firewall_live_rules()
    _verify_mcp_local_health()
    if _firewall_service_pids() != expected_pids:
        _fail("firewall_profile_service_pid_changed")


def install_firewall_profile(profile: str) -> dict:
    if os.geteuid() != 0 or profile != FIREWALL_PROFILE_ID:
        _fail("firewall_profile_not_approved")
    if not all(path.is_dir() and not path.is_symlink()
               for path in (ROOT, PRIVATE_BACKUPS, STAGING, VENV)):
        _fail("host_environment_invalid")
    backup_parent = PRIVATE_BACKUPS.stat(follow_symlinks=False)
    if (backup_parent.st_uid != 0 or backup_parent.st_gid != 0
            or stat.S_IMODE(backup_parent.st_mode) != 0o700):
        _fail("firewall_profile_backup_parent_invalid")
    with _file_lock(DEPLOY_LOCK, create=False):
        _check_path_chain(FIREWALL_STAGE, directory=True)
        stage_info = FIREWALL_STAGE.stat(follow_symlinks=False)
        if stage_info.st_uid != 0 or stage_info.st_gid != 0 or stat.S_IMODE(stage_info.st_mode) != 0o700:
            _fail("firewall_profile_stage_invalid")
        if {entry.name for entry in FIREWALL_STAGE.iterdir()} != set(_firewall_file_map()):
            _fail("firewall_profile_stage_inventory_mismatch")
        candidate = {}
        for name, (_target, expected_sha, expected_mode) in _firewall_file_map().items():
            source = FIREWALL_STAGE / name
            _check_path_chain(source)
            body, info = _read_host_regular(source)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) not in (0o600, expected_mode)):
                _fail("firewall_profile_stage_file_invalid")
            if not SAFE_SHA256.fullmatch(expected_sha) or _sha256(body) != expected_sha:
                _fail("firewall_profile_candidate_hash_mismatch")
            candidate[name] = body
        _run("systemctl", "is-active", "--quiet", "47flare-core-standalone-firewall.service")
        _verify_firewall_live_rules()
        _verify_mcp_local_health()
        pids_before = _firewall_service_pids()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_id = f"{FIREWALL_BACKUP_PREFIX}{stamp}-{secrets.token_hex(4)}"
        backup = PRIVATE_BACKUPS / backup_id
        manifest = _save_firewall_backup(backup)
        try:
            for name, (target, _approved_sha, mode) in _firewall_file_map().items():
                _atomic_host_file(target, candidate[name], uid=0, gid=0, mode=mode)
            _verify_firewall_files(candidate)
            _reload_firewall_no_restart(pids_before)
        except BaseException as original:
            try:
                _restore_firewall_backup(backup, manifest)
                # Do not reapply the previous file: the pre-existing in-memory
                # table contains the owner's temporary loopback exception and
                # is what keeps the running MCP healthy during this operation.
                _run("systemctl", "daemon-reload")
                _verify_firewall_live_rules()
                _verify_mcp_local_health()
                if _firewall_service_pids() != pids_before:
                    _fail("firewall_profile_recovery_service_pid_changed")
            except BaseException as recovery:
                raise DeployError(f"recovery_required:{backup_id}:{type(original).__name__}:{type(recovery).__name__}")
            raise DeployError(f"firewall_profile_failed_recovered:{type(original).__name__}")
        return {"status": "firewall_profile_installed", "profile": FIREWALL_PROFILE_ID,
                "backup_id": backup_id, "files_verified": len(candidate),
                "firewall_reloaded": True, "services_restarted": False}


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    pack = sub.add_parser("package")
    pack.add_argument("--repository", required=True, type=Path)
    pack.add_argument("--commit", required=True)
    pack.add_argument("--branch", required=True)
    pack.add_argument("--release", required=True)
    pack.add_argument("--file", action="append", required=True)
    pack.add_argument("--output", required=True, type=Path)
    local_check = sub.add_parser("preflight-local")
    local_check.add_argument("--repository", required=True, type=Path)
    local_check.add_argument("--commit", required=True)
    local_check.add_argument("--branch", required=True)
    local_check.add_argument("--release", required=True)
    local_check.add_argument("--file", action="append", required=True)
    local_check.add_argument("--artifact-manifest", required=True, type=Path)
    local_check.add_argument("--output", required=True, type=Path)
    host_check = sub.add_parser("preflight")
    host_check.add_argument("--expected-current", required=True)
    host_check.add_argument("--release", required=True)
    policy_plan_parser = sub.add_parser("policy-plan")
    policy_plan_parser.add_argument("--expected-current", required=True)
    policy_apply_parser = sub.add_parser("policy-apply")
    policy_apply_parser.add_argument("--expected-current", required=True)
    policy_apply_parser.add_argument("--expected-config-sha256", required=True)
    policy_apply_parser.add_argument("--expected-candidate-sha256", required=True)
    policy_rollback_parser = sub.add_parser("policy-rollback")
    policy_rollback_parser.add_argument("--expected-current", required=True)
    policy_rollback_parser.add_argument("--backup-id", required=True)
    policy_rollback_parser.add_argument("--expected-config-sha256", required=True)
    policy_rollback_parser.add_argument("--expected-backup-sha256", required=True)
    deploy = sub.add_parser("promote")
    deploy.add_argument("--archive", required=True, type=Path)
    deploy.add_argument("--sha256", required=True)
    deploy.add_argument("--expected-current", required=True)
    revert = sub.add_parser("rollback")
    revert.add_argument("--expected-current", required=True)
    revert.add_argument("--target-release", required=True)
    install = sub.add_parser("install-helper")
    install.add_argument("--source", required=True, type=Path)
    install.add_argument("--sha256", required=True)
    firewall = sub.add_parser("install-firewall-profile")
    firewall.add_argument("--profile", required=True)
    firewall_stage = sub.add_parser("stage-firewall-file")
    firewall_stage.add_argument("--name", required=True)
    args = parser.parse_args()
    try:
        if args.action == "package":
            result = package_overlay(args.repository, args.commit, args.branch,
                                     args.release, args.file, args.output)
            print(json.dumps({"status": "packaged", **result}, sort_keys=True))
        elif args.action == "preflight-local":
            print(json.dumps(preflight_local(
                args.repository, args.branch, args.commit, args.release,
                args.file, args.artifact_manifest, args.output), sort_keys=True))
        elif args.action == "preflight":
            print(json.dumps(preflight_host(args.expected_current, args.release), sort_keys=True))
        elif args.action == "policy-plan":
            print(json.dumps(policy_plan(args.expected_current), sort_keys=True))
        elif args.action == "policy-apply":
            print(json.dumps(policy_apply(args.expected_current,
                                          args.expected_config_sha256,
                                          args.expected_candidate_sha256), sort_keys=True))
        elif args.action == "policy-rollback":
            print(json.dumps(policy_rollback(args.expected_current, args.backup_id,
                                             args.expected_config_sha256,
                                             args.expected_backup_sha256), sort_keys=True))
        elif args.action == "promote":
            print(json.dumps(promote(args.archive, args.sha256, args.expected_current),
                             sort_keys=True))
        elif args.action == "rollback":
            print(json.dumps(rollback(args.expected_current, args.target_release),
                             sort_keys=True))
        elif args.action == "install-firewall-profile":
            print(json.dumps(install_firewall_profile(args.profile), sort_keys=True))
        elif args.action == "stage-firewall-file":
            print(json.dumps(stage_firewall_file(args.name), sort_keys=True))
        else:
            print(json.dumps(install_self(args.source, args.sha256), sort_keys=True))
        return 0
    except DeployError as exc:
        print(json.dumps({"status": "rejected", "reason": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
