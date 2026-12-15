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
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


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
REQUIRED_HEALTH_SERVICES = (
    "47flare-core-standalone.service",
    "47flare-core-plugin-worker.service",
    "47flare-application-gateway-host.service",
    "47flare-application-gateway-proxy.service",
)
PROMOTER_CAPABILITIES = (
    "gateway-host-lifecycle-v1",
    "gateway-host-mtls-health-v1",
    "worker-composition-recovery-v1",
)
REQUIRED_PROMOTER_CAPABILITIES = frozenset({
    "gateway-host-lifecycle-v1",
    "gateway-host-mtls-health-v1",
    "worker-composition-recovery-v1",
})
PROMOTER_INSTALL_GUARD_VERSION = 3
WORKER_RECOVERY_SOURCE_COMMIT = "be17ca51b1701c0c7971ff6217559624278f1ca0"
WORKER_RECOVERY_PLUGIN_SHA256 = "180c52113569a78fbb6dfa0e0e6bd0d097a4df576b36c466a6dfe0a71150a8b2"
GATEWAY_HOST_UNIT = "47flare-application-gateway-host.service"
GATEWAY_PROXY_UNIT = "47flare-application-gateway-proxy.service"
GATEWAY_PROXY_CONFIG = Path("/etc/47flare-application-gateway/application-gateway-proxy.json")
GATEWAY_HOST_PRIVATE_HEALTH = (
    "https://10.50.0.100:18771/application-gateway/v1/authorize")
CORE_HEALTH = "https://mc.47flare.com/core/health"
GATEWAY_HEALTH = "https://core.47flare.com/application-gateway/demo/health"
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_OVERLAY_BYTES = 16 * 1024 * 1024
SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{2,62}\Z")
SAFE_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
SAFE_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")


class DeployError(RuntimeError):
    pass


def _fail(code: str) -> None:
    raise DeployError(code)


def _literal_top_level(tree: ast.Module, name: str):
    """Read a literal module constant without importing or executing a helper."""
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == name
                for target in node.targets):
            try:
                return ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError):
                return None
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.target.id == name:
            try:
                return ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError):
                return None
    return None


def _validate_helper_source(body: bytes, *, current_body: bytes | None = None) -> None:
    """Reject stale helper candidates before replacing the installed promoter.

    The installed helper is a root-owned deployment boundary. A branch may be
    older than the runtime, so require the Gateway lifecycle contract in the
    candidate itself and prevent a candidate from dropping capabilities
    already declared by the installed helper. Parsing is static; candidate
    code is never executed during this check.
    """
    try:
        candidate = ast.parse(body.decode("utf-8"))
    except (UnicodeDecodeError, SyntaxError):
        _fail("helper_source_invalid")

    capabilities = _literal_top_level(candidate, "PROMOTER_CAPABILITIES")
    guard_version = _literal_top_level(candidate, "PROMOTER_INSTALL_GUARD_VERSION")
    services = _literal_top_level(candidate, "SERVICES")
    health_services = _literal_top_level(candidate, "REQUIRED_HEALTH_SERVICES")
    if not isinstance(capabilities, (tuple, list)) or not all(
            isinstance(item, str) for item in capabilities):
        _fail("helper_capabilities_invalid")
    if not REQUIRED_PROMOTER_CAPABILITIES.issubset(capabilities):
        _fail("helper_gateway_lifecycle_required")
    if type(guard_version) is not int or guard_version < 1:
        _fail("helper_install_guard_required")
    if not isinstance(services, (tuple, list)) or not all(
            isinstance(item, str) for item in services) \
            or len(services) != len(set(services)) or GATEWAY_HOST_UNIT not in services:
        _fail("helper_gateway_lifecycle_services_invalid")
    if not isinstance(health_services, (tuple, list)) or not all(
            isinstance(item, str) for item in health_services) \
            or GATEWAY_HOST_UNIT not in health_services \
            or GATEWAY_PROXY_UNIT not in health_services:
        _fail("helper_gateway_lifecycle_health_invalid")
    promotion_health = next((node for node in candidate.body
                             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                             and node.name == "_promotion_healthy"), None)
    if (promotion_health is None or not any(
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "_gateway_host_healthy"
            for node in ast.walk(promotion_health))):
        _fail("helper_gateway_host_probe_required")

    if current_body is None:
        return
    try:
        current = ast.parse(current_body.decode("utf-8"))
    except (UnicodeDecodeError, SyntaxError):
        return
    current_capabilities = _literal_top_level(current, "PROMOTER_CAPABILITIES")
    if isinstance(current_capabilities, (tuple, list)) and not set(
            current_capabilities).issubset(capabilities):
        _fail("helper_capability_downgrade")
    current_guard_version = _literal_top_level(current, "PROMOTER_INSTALL_GUARD_VERSION")
    if type(current_guard_version) is int and guard_version < current_guard_version:
        _fail("helper_install_guard_downgrade")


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
        if (_gateway_host_healthy()
                and all(_healthy(url) for url in (CORE_HEALTH, GATEWAY_HEALTH))):
            return True
        time.sleep(2)
    return False


def _gateway_host_healthy() -> bool:
    """Probe the private Host API directly using its configured mTLS identity.

    An empty JSON object is intentionally rejected by the existing authorize
    endpoint after TLS and certificate allowlist validation. HTTP 400 is the
    expected application response; 401, transport/TLS failures, or any other
    status mean the Host is not operational. No authorization is issued and
    the probe does not create a handoff or mutate state.
    """
    try:
        document = json.loads(GATEWAY_PROXY_CONFIG.read_text(encoding="utf-8"))
        certificate = document["certificate"]
        private_key = document["private_key"]
        host_ca = document["host_ca"]
        if not all(isinstance(value, str) and value.startswith("/")
                   for value in (certificate, private_key, host_ca)):
            return False
        context = ssl.create_default_context(cafile=host_ca)
        context.load_cert_chain(certfile=certificate, keyfile=private_key)
        request = Request(GATEWAY_HOST_PRIVATE_HEALTH, data=b"{}", method="POST",
                          headers={"Content-Type": "application/json",
                                   "Accept": "application/json"})
        try:
            with urlopen(request, context=context, timeout=5) as response:
                return response.status == 400
        except HTTPError as response:
            return response.code == 400
    except (OSError, UnicodeError, ValueError, KeyError, TypeError,
            ssl.SSLError, URLError):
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
                or desired != applied or not isinstance(composition, str)):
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


def _worker_recovery_preflight() -> dict[str, object]:
    """Allow one narrowly scoped repair for the known inactive-plugin guard bug.

    Core, Gateway Host/Proxy and public/private health remain mandatory. The
    only accepted outage is a failed worker with the exact composition guard
    traceback and a coherent Desired=Applied plugin snapshot. Promotion still
    has to pass the normal post-start worker heartbeat gate or it rolls back.
    """
    for service in (SERVICES[0], GATEWAY_HOST_UNIT, GATEWAY_PROXY_UNIT):
        if _run("systemctl", "is-active", service) != "active":
            _fail("worker_recovery_other_service_unhealthy")
    # `systemctl is-active` exits non-zero for an expected `failed` state;
    # _run intentionally treats non-zero as an operation failure. Query the
    # unit property instead so the preflight can classify the state safely.
    if _run("systemctl", "show", SERVICES[1], "-p", "ActiveState", "--value") != "failed":
        _fail("worker_recovery_expected_failed_worker")
    if _run("systemctl", "show", SERVICES[1], "-p", "Result", "--value") != "exit-code":
        _fail("worker_recovery_failure_state_unverified")
    invocation_id = _run("systemctl", "show", SERVICES[1], "-p", "InvocationID", "--value")
    if not re.fullmatch(r"[0-9a-fA-F]{32}", invocation_id):
        _fail("worker_recovery_invocation_unverified")
    journal = _run("journalctl", "--no-pager", "-o", "cat",
                   f"_SYSTEMD_INVOCATION_ID={invocation_id}")
    if "RuntimeError: worker_composition_not_applied" not in journal:
        _fail("worker_recovery_cause_unverified")
    if not _healthy(CORE_HEALTH) or not _healthy(GATEWAY_HEALTH) or not _gateway_host_healthy():
        _fail("worker_recovery_predeploy_health_failed")
    snapshot = _plugin_snapshot()
    rows = snapshot["plugins"]
    disabled = {row[0] for row in rows if row[2] is False and row[3] is False}
    if not disabled or not any(row[2] is True and row[3] is True for row in rows):
        _fail("worker_recovery_composition_not_applicable")
    return snapshot


def _validate_worker_recovery_overlay(overlay: dict[str, bytes]) -> None:
    if set(overlay) != {"core/plugin_worker.py"}:
        _fail("worker_recovery_overlay_scope_invalid")


def _validate_worker_recovery_source(manifest: dict, overlay: dict[str, bytes]) -> None:
    if manifest.get("source_commit") != WORKER_RECOVERY_SOURCE_COMMIT:
        _fail("worker_recovery_source_commit_invalid")
    _validate_worker_recovery_overlay(overlay)
    if _sha256(overlay["core/plugin_worker.py"]) != WORKER_RECOVERY_PLUGIN_SHA256:
        _fail("worker_recovery_source_digest_invalid")


def _same_plugin_set(left: dict[str, object], right: dict[str, object]) -> bool:
    """Compare stable plugin state while allowing a new runtime composition ID."""
    return left.get("plugins") == right.get("plugins")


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


def _start_services() -> None:
    """Start Core before its worker and the dependent Gateway Host."""
    for service in SERVICES:
        _run("systemctl", "start", service)


def _recover_services(started_after: float) -> bool:
    """Best-effort full recovery, followed by the same promotion health gate."""
    for service in reversed(SERVICES):
        subprocess.run(("systemctl", "stop", service), capture_output=True, timeout=30)
    for service in SERVICES:
        subprocess.run(("systemctl", "start", service), capture_output=True, timeout=30)
    return _promotion_healthy(started_after)


def _services_active() -> bool:
    # The proxy is independently operated: require it for the Gateway health
    # path, but do not stop/restart it as part of a Core code promotion.
    return all(_run("systemctl", "is-active", service) == "active"
               for service in REQUIRED_HEALTH_SERVICES)


def _promotion_healthy(started_after: float) -> bool:
    for _ in range(60):
        if (_services_active() and _gateway_host_healthy()
                and all(_healthy(url) for url in (CORE_HEALTH, GATEWAY_HEALTH))):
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


def promote(archive: Path, archive_sha: str, expected_current: str, *,
            worker_recovery: bool = False) -> dict:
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
        if worker_recovery:
            composition_before = _worker_recovery_preflight()
        else:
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
        if worker_recovery:
            _validate_worker_recovery_source(manifest, overlay)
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
        _validate_helper_source(body, current_body=destination.read_bytes())
        backup = PRIVATE_BACKUPS / "core-release-helper-previous.py"
        if not backup.exists():
            shutil.copy2(destination, backup)
            os.chown(backup, 0, 0)
            os.chmod(backup, 0o600)
    else:
        _validate_helper_source(body)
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
    deploy = sub.add_parser("promote")
    deploy.add_argument("--archive", required=True, type=Path)
    deploy.add_argument("--sha256", required=True)
    deploy.add_argument("--expected-current", required=True)
    recover_worker = sub.add_parser("promote-worker-composition")
    recover_worker.add_argument("--archive", required=True, type=Path)
    recover_worker.add_argument("--sha256", required=True)
    recover_worker.add_argument("--expected-current", required=True)
    revert = sub.add_parser("rollback")
    revert.add_argument("--expected-current", required=True)
    revert.add_argument("--target-release", required=True)
    install = sub.add_parser("install-helper")
    install.add_argument("--source", required=True, type=Path)
    install.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        if args.action == "package":
            result = package_overlay(args.repository, args.commit, args.branch,
                                     args.release, args.file, args.output)
            print(json.dumps({"status": "packaged", **result}, sort_keys=True))
        elif args.action == "promote":
            print(json.dumps(promote(args.archive, args.sha256, args.expected_current),
                             sort_keys=True))
        elif args.action == "promote-worker-composition":
            print(json.dumps(promote(args.archive, args.sha256, args.expected_current,
                                     worker_recovery=True), sort_keys=True))
        elif args.action == "rollback":
            print(json.dumps(rollback(args.expected_current, args.target_release),
                             sort_keys=True))
        else:
            print(json.dumps(install_self(args.source, args.sha256), sort_keys=True))
        return 0
    except DeployError as exc:
        print(json.dumps({"status": "rejected", "reason": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
