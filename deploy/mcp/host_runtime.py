#!/usr/bin/env python3
"""Bounded host-owned MCP runtime/configuration operations for CT 47000."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen


ROOT = Path("/opt/47flare-core-standalone")
INSTANCE = ROOT / "instance"
MCP_ROOT = ROOT / "mcp"
RELEASES = MCP_ROOT / "releases"
STAGING = ROOT / "staging"
CORE_ENV = INSTANCE / "mcp-core-oauth.env"
MCP_ENV = INSTANCE / "mcp-service.env"
CORE_DROPIN = Path("/etc/systemd/system/47flare-core-standalone.service.d/99-mcp-oauth.conf")
MCP_UNIT = Path("/etc/systemd/system/47flare-mission-control-mcp.service")
BACKUPS = ROOT / "private-backups" / "mcp-host"
LOCK = Path("/run/lock/47flare-mcp-host.lock")
BACKUP_RE = re.compile(r"mcp-host-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z")
RELEASE_RE = re.compile(r"mcp-[0-9a-f]{7,40}\Z")
MAX_BUNDLE = 100 * 1024 * 1024
PUBLIC_CORE_HEALTH = "https://mc.47flare.com/core/health"
PUBLIC_OAUTH_DISCOVERY = "https://mc.47flare.com/.well-known/oauth-authorization-server"


class OperationError(RuntimeError):
    pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@contextlib.contextmanager
def _lock():
    import fcntl
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise OperationError("mcp_lock_invalid")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise OperationError("mcp_operation_busy") from exc
        yield
    finally:
        os.close(fd)


def _run(*args: str, failure_code: str = "mcp_host_operation_failed") -> None:
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise OperationError(failure_code)


def _create_venv(path: Path) -> None:
    try:
        subprocess.run(["/usr/bin/python3", "-m", "venv", str(path)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True)
    except (OSError, subprocess.SubprocessError):
        raise OperationError("mcp_venv_create_failed") from None


def _http_status(url: str) -> int:
    try:
        with urlopen(url, timeout=12) as response:
            return response.status
    except Exception:
        return 0


def _wait_http_status(url: str, expected: int, *, attempts: int = 60,
                      interval: float = 1.0) -> int:
    """Wait briefly for a restarted service; fail immediately on stable client errors."""
    last_status = 0
    for index in range(attempts):
        last_status = _http_status(url)
        if last_status == expected or last_status not in {0, 502, 503, 504}:
            return last_status
        if index + 1 < attempts:
            time.sleep(interval)
    return last_status


def _require_root():
    if os.geteuid() != 0:
        raise OperationError("mcp_host_operation_requires_root")


def _regular_or_absent(path: Path) -> bool:
    if path.is_symlink():
        raise OperationError("mcp_host_path_symlink")
    if not path.exists():
        return False
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode):
        raise OperationError("mcp_host_path_not_regular")
    return True


def _read_env_file(path: Path, expected: set[str]) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise OperationError("mcp_runtime_config_missing")
    info = path.stat(follow_symlinks=False)
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        raise OperationError("mcp_runtime_config_permissions_invalid")
    parsed = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or "=" not in line:
            raise OperationError("mcp_runtime_config_format_invalid")
        key, value = line.split("=", 1)
        if key in parsed or key not in expected or not value:
            raise OperationError("mcp_runtime_config_format_invalid")
        parsed[key] = value
    if set(parsed) != expected:
        raise OperationError("mcp_runtime_config_format_invalid")
    return parsed


def _validate_runtime_config():
    core = _read_env_file(CORE_ENV, {"CORE_EXTERNAL_OAUTH_ISSUER", "CORE_MCP_RESOURCE_URI",
                                     "CORE_MCP_INTROSPECTION_SECRET"})
    mcp = _read_env_file(MCP_ENV, {"MCP_PUBLIC_URL", "MCP_CORE_URL", "MCP_OAUTH_ISSUER",
                                   "MCP_INTROSPECTION_SECRET", "MCP_BIND_HOST", "MCP_BIND_PORT"})
    if (core["CORE_EXTERNAL_OAUTH_ISSUER"] != "https://mc.47flare.com"
            or core["CORE_MCP_RESOURCE_URI"] != "https://mc.47flare.com/mcp"
            or mcp["MCP_PUBLIC_URL"] != "https://mc.47flare.com"
            or mcp["MCP_CORE_URL"] != "https://core.47flare.com"
            or mcp["MCP_OAUTH_ISSUER"] != "https://mc.47flare.com"
            or mcp["MCP_BIND_HOST"] != "192.168.1.100"
            or mcp["MCP_BIND_PORT"] != "18771"
            or len(core["CORE_MCP_INTROSPECTION_SECRET"]) < 32
            or core["CORE_MCP_INTROSPECTION_SECRET"] != mcp["MCP_INTROSPECTION_SECRET"]):
        raise OperationError("mcp_runtime_config_contract_invalid")


def _atomic_write(path: Path, data: bytes, mode: int):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise OperationError("mcp_host_parent_symlink")
    temp = path.parent / ("." + path.name + ".mcp-tmp-" + secrets.token_hex(6))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except Exception:
        temp.unlink(missing_ok=True)
        raise


def _state_backup() -> str:
    paths = {"core_env": CORE_ENV, "mcp_env": MCP_ENV,
             "core_dropin": CORE_DROPIN, "mcp_unit": MCP_UNIT}
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    backup_id = "mcp-host-" + stamp + "-" + secrets.token_hex(4)
    BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(BACKUPS.parent, 0o700)
    os.chmod(BACKUPS, 0o700)
    directory = BACKUPS / backup_id
    directory.mkdir(mode=0o700)
    current = MCP_ROOT / "current"
    current_target = None
    if current.is_symlink():
        current_target = os.readlink(current)
        target_path = Path(current_target)
        if (target_path.parent != RELEASES or not RELEASE_RE.fullmatch(target_path.name)):
            raise OperationError("mcp_current_target_invalid")
    elif current.exists():
        raise OperationError("mcp_current_not_symlink")
    manifest = {"format": 1, "backup_id": backup_id,
                "current_target": current_target, "files": {}}
    for name, path in paths.items():
        exists = _regular_or_absent(path)
        item = {"path": str(path), "exists": exists}
        if exists:
            data = path.read_bytes()
            target = directory / (name + ".bak")
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            item["sha256"] = _sha(data)
            item["mode"] = stat.S_IMODE(path.stat(follow_symlinks=False).st_mode)
        manifest["files"][name] = item
    body = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    _atomic_write(directory / "manifest.json", body, 0o600)
    return backup_id


def _restore_config(backup_id: str):
    manifest = _validate_backup(backup_id)
    directory = BACKUPS / backup_id
    by_name = {"core_env": CORE_ENV, "mcp_env": MCP_ENV,
               "core_dropin": CORE_DROPIN, "mcp_unit": MCP_UNIT}
    for name, target in by_name.items():
        saved = manifest["files"][name]
        if saved.get("path") != str(target):
            raise OperationError("mcp_backup_path_invalid")
        if saved.get("exists"):
            source = directory / (name + ".bak")
            data = source.read_bytes()
            if source.is_symlink() or _sha(data) != saved.get("sha256"):
                raise OperationError("mcp_backup_hash_invalid")
            _atomic_write(target, data, int(saved["mode"]))
        else:
            if target.is_symlink():
                raise OperationError("mcp_host_path_symlink")
            target.unlink(missing_ok=True)


def _validate_backup(backup_id: str):
    if not BACKUP_RE.fullmatch(backup_id):
        raise OperationError("mcp_backup_id_invalid")
    directory = BACKUPS / backup_id
    if directory.is_symlink() or not directory.is_dir():
        raise OperationError("mcp_backup_missing")
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("backup_id") != backup_id or set(manifest.get("files", {})) != {
            "core_env", "mcp_env", "core_dropin", "mcp_unit"}:
        raise OperationError("mcp_backup_manifest_invalid")
    by_name = {"core_env": CORE_ENV, "mcp_env": MCP_ENV,
               "core_dropin": CORE_DROPIN, "mcp_unit": MCP_UNIT}
    for name, target in by_name.items():
        saved = manifest["files"][name]
        if saved.get("path") != str(target):
            raise OperationError("mcp_backup_path_invalid")
        if saved.get("exists"):
            source = directory / (name + ".bak")
            if source.is_symlink() or not source.is_file():
                raise OperationError("mcp_backup_file_invalid")
            if _sha(source.read_bytes()) != saved.get("sha256"):
                raise OperationError("mcp_backup_hash_invalid")
    return manifest


def configure() -> str:
    _require_root()
    with _lock():
        if _http_status(PUBLIC_CORE_HEALTH) != 200:
            raise OperationError("core_health_precondition_failed")
        if any(_regular_or_absent(p) for p in (CORE_ENV, MCP_ENV, CORE_DROPIN, MCP_UNIT)):
            raise OperationError("mcp_host_configuration_already_present")
        backup_id = _state_backup()
        secret = secrets.token_urlsafe(48)
        core_env = ("CORE_EXTERNAL_OAUTH_ISSUER=https://mc.47flare.com\n"
                    "CORE_MCP_RESOURCE_URI=https://mc.47flare.com/mcp\n"
                    f"CORE_MCP_INTROSPECTION_SECRET={secret}\n").encode()
        mcp_env = ("MCP_PUBLIC_URL=https://mc.47flare.com\n"
                   "MCP_CORE_URL=https://core.47flare.com\n"
                   "MCP_OAUTH_ISSUER=https://mc.47flare.com\n"
                   f"MCP_INTROSPECTION_SECRET={secret}\n"
                   "MCP_BIND_HOST=192.168.1.100\nMCP_BIND_PORT=18771\n").encode()
        dropin = ("[Service]\nEnvironmentFile=" + str(CORE_ENV) + "\n").encode()
        try:
            _atomic_write(CORE_ENV, core_env, 0o600)
            _atomic_write(MCP_ENV, mcp_env, 0o600)
            _atomic_write(CORE_DROPIN, dropin, 0o644)
            _run("systemctl", "daemon-reload")
            _run("systemctl", "restart", "47flare-core-standalone.service")
            health_status = _wait_http_status(PUBLIC_CORE_HEALTH, 200)
            if health_status != 200:
                raise OperationError("core_health_after_oauth_config_http_" + str(health_status))
            status = _wait_http_status(PUBLIC_OAUTH_DISCOVERY, 200)
            if status != 200:
                raise OperationError("oauth_discovery_after_config_http_" + str(status))
        except Exception:
            _restore_config(backup_id)
            _run("systemctl", "daemon-reload")
            _run("systemctl", "restart", "47flare-core-standalone.service")
            raise
        return backup_id


def rollback_config(backup_id: str):
    _require_root()
    with _lock():
        if MCP_UNIT.exists():
            _run("systemctl", "stop", "47flare-mission-control-mcp.service")
            _run("systemctl", "disable", "47flare-mission-control-mcp.service")
        current = MCP_ROOT / "current"
        if current.is_symlink():
            current.unlink()
        _restore_config(backup_id)
        _run("systemctl", "daemon-reload")
        _run("systemctl", "restart", "47flare-core-standalone.service")
        health_status = _wait_http_status(PUBLIC_CORE_HEALTH, 200)
        if health_status != 200:
            raise OperationError("core_health_after_config_rollback_http_" + str(health_status))


def _manifest_and_files(bundle: Path, expected_sha: str):
    if bundle.resolve(strict=True) != STAGING / bundle.name or bundle.name in (".", ".."):
        raise OperationError("mcp_bundle_path_invalid")
    if bundle.is_symlink() or not bundle.is_file() or bundle.stat().st_size > MAX_BUNDLE:
        raise OperationError("mcp_bundle_invalid")
    raw = bundle.read_bytes()
    if _sha(raw) != expected_sha:
        raise OperationError("mcp_bundle_hash_mismatch")
    with tarfile.open(bundle, "r:gz") as archive:
        members = archive.getmembers()
        names = [m.name for m in members]
        if (len(names) != len(set(names)) or "manifest.json" not in names
                or len(members) > 128 or any(not m.isfile() for m in members)):
            raise OperationError("mcp_bundle_members_invalid")
        if any(name.startswith("/") or ".." in Path(name).parts or "\\" in name for name in names):
            raise OperationError("mcp_bundle_path_invalid")
        manifest = json.load(archive.extractfile("manifest.json"))
        files = manifest.get("files")
        if (manifest.get("format") != 1
                or not re.fullmatch(r"[0-9a-f]{40}", manifest.get("source_commit", ""))
                or not isinstance(files, dict)
                or set(files) != set(names) - {"manifest.json"}):
            raise OperationError("mcp_bundle_manifest_invalid")
        result = {}
        total = 0
        for member in members:
            if member.name == "manifest.json":
                continue
            if member.name not in {"requirements.lock", "47flare-mission-control-mcp.service"} and not member.name.startswith("wheelhouse/"):
                raise OperationError("mcp_bundle_member_not_allowlisted")
            if member.name.startswith("wheelhouse/") and not re.fullmatch(r"wheelhouse/[A-Za-z0-9_.+-]+\.whl", member.name):
                raise OperationError("mcp_bundle_wheel_name_invalid")
            if member.size > 30 * 1024 * 1024:
                raise OperationError("mcp_bundle_member_too_large")
            stream = archive.extractfile(member)
            data = stream.read(member.size + 1)
            if len(data) != member.size or _sha(data) != files[member.name]:
                raise OperationError("mcp_bundle_member_hash_mismatch")
            result[member.name] = data
            total += len(data)
        if total > MAX_BUNDLE:
            raise OperationError("mcp_bundle_payload_too_large")
        return manifest, result


def install(bundle_path: str, expected_sha: str, release: str) -> str:
    _require_root()
    if not RELEASE_RE.fullmatch(release) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        raise OperationError("mcp_install_arguments_invalid")
    bundle = Path(bundle_path)
    with _lock():
        discovery_status = _http_status(PUBLIC_OAUTH_DISCOVERY)
        if discovery_status != 200:
            raise OperationError("core_oauth_discovery_http_" + str(discovery_status))
        _validate_runtime_config()
        unit_data = None
        manifest, files = _manifest_and_files(bundle, expected_sha)
        if manifest.get("release") != release:
            raise OperationError("mcp_release_manifest_mismatch")
        unit_data = files.pop("47flare-mission-control-mcp.service", None)
        lock_data = files.pop("requirements.lock", None)
        if not unit_data or not lock_data or not files:
            raise OperationError("mcp_bundle_incomplete")
        unit_path = Path("/etc/systemd/system/47flare-mission-control-mcp.service")
        unit_text = unit_data.decode("utf-8", "strict")
        if ("User=flarecore" not in unit_text or str(MCP_ENV) not in unit_text
                or "ExecStartPre=" not in unit_text or "ExecStartPost=" not in unit_text):
            raise OperationError("mcp_unit_contract_invalid")
        old_target = None
        current = MCP_ROOT / "current"
        if current.is_symlink():
            old_target = os.readlink(current)
        elif current.exists():
            raise OperationError("mcp_current_not_symlink")
        backup_id = _state_backup()
        work = Path(tempfile.mkdtemp(prefix=".mcp-install-", dir=STAGING))
        try:
            wheel_dir = work / "wheelhouse"
            wheel_dir.mkdir(mode=0o700)
            for name, data in files.items():
                filename = Path(name).name
                if not filename.endswith(".whl"):
                    raise OperationError("mcp_bundle_wheel_invalid")
                (wheel_dir / filename).write_bytes(data)
            (work / "requirements.lock").write_bytes(lock_data)
            final_release = RELEASES / release
            if final_release.exists():
                raise OperationError("mcp_release_already_exists")
            RELEASES.mkdir(parents=True, exist_ok=True)
            os.chmod(RELEASES.parent, 0o755)
            # venv console scripts embed their absolute interpreter path. Build at
            # the final immutable release path; renaming a populated venv breaks shebangs.
            final_release.mkdir(mode=0o700)
            _create_venv(final_release / "venv")
            shutil.copytree(wheel_dir, final_release / "wheelhouse")
            shutil.copy2(work / "requirements.lock", final_release / "requirements.lock")
            python = final_release / "venv/bin/python"
            _run(str(python), "-m", "pip", "install", "--no-index", "--find-links",
                 str(final_release / "wheelhouse"), "--require-hashes", "-r",
                 str(final_release / "requirements.lock"), failure_code="mcp_dependency_install_failed")
            _run(str(python), "-m", "pip", "check", failure_code="mcp_dependency_check_failed")
            os.chown(final_release, 0, 0)
            for root, dirs, names in os.walk(final_release):
                os.chown(root, 0, 0)
                os.chmod(root, 0o755)
                for name in names:
                    path = Path(root) / name
                    if not path.is_symlink():
                        os.chown(path, 0, 0)
            current_new = MCP_ROOT / ".current-new"
            current_new.unlink(missing_ok=True)
            os.symlink(str(final_release), current_new)
            os.replace(current_new, current)
            _atomic_write(unit_path, unit_data, 0o644)
            _run("systemctl", "daemon-reload", failure_code="mcp_systemd_reload_failed")
            _run("systemctl", "enable", "47flare-mission-control-mcp.service",
                 failure_code="mcp_unit_enable_failed")
            _run("systemctl", "restart", "47flare-mission-control-mcp.service",
                 failure_code="mcp_service_start_failed")
            _run("systemctl", "is-active", "--quiet", "47flare-mission-control-mcp.service",
                 failure_code="mcp_service_inactive")
        # ExecStartPost runs the healthcheck with the unit's EnvironmentFile.
        # Running the script directly here would omit those variables and fail.
            if old_target and old_target == str(final_release):
                raise OperationError("mcp_release_target_not_changed")
            return backup_id
        except Exception:
            if old_target:
                link = MCP_ROOT / ".current-rollback"
                link.unlink(missing_ok=True)
                os.symlink(old_target, link)
                os.replace(link, current)
            else:
                current.unlink(missing_ok=True)
            _restore_config_unit_only(backup_id)
            _run("systemctl", "daemon-reload")
            if old_target:
                _run("systemctl", "restart", "47flare-mission-control-mcp.service")
            else:
                _run("systemctl", "stop", "47flare-mission-control-mcp.service")
                _run("systemctl", "disable", "47flare-mission-control-mcp.service")
            if not current.is_symlink() or current.resolve(strict=False) != final_release:
                shutil.rmtree(final_release, ignore_errors=True)
            raise
        finally:
            shutil.rmtree(work, ignore_errors=True)


def _restore_config_unit_only(backup_id: str):
    # install rollback is limited to the MCP unit; OAuth Core settings remain enabled.
    manifest = json.loads((BACKUPS / backup_id / "manifest.json").read_text(encoding="utf-8"))
    state = manifest["files"]["mcp_unit"]
    if state.get("exists"):
        data = (BACKUPS / backup_id / "mcp_unit.bak").read_bytes()
        if _sha(data) != state.get("sha256"):
            raise OperationError("mcp_unit_backup_hash_invalid")
        _atomic_write(MCP_UNIT, data, int(state["mode"]))
    else:
        MCP_UNIT.unlink(missing_ok=True)


def rollback_install(backup_id: str, release: str):
    _require_root()
    if not RELEASE_RE.fullmatch(release):
        raise OperationError("mcp_release_invalid")
    with _lock():
        manifest = _validate_backup(backup_id)
        current = MCP_ROOT / "current"
        if not current.is_symlink() or not Path(os.readlink(current)).name == release:
            raise OperationError("mcp_rollback_current_mismatch")
        _restore_config_unit_only(backup_id)
        # A first install has no previous MCP symlink; disable cleanly.
        previous_target = manifest.get("current_target")
        if previous_target:
            link = MCP_ROOT / ".current-rollback"
            link.unlink(missing_ok=True)
            os.symlink(previous_target, link)
            os.replace(link, current)
        else:
            current.unlink(missing_ok=True)
        _run("systemctl", "daemon-reload")
        if previous_target:
            _run("systemctl", "restart", "47flare-mission-control-mcp.service")
        else:
            _run("systemctl", "stop", "47flare-mission-control-mcp.service")
            _run("systemctl", "disable", "47flare-mission-control-mcp.service")


def main(argv=None) -> int:
    _require_root()
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("configure")
    rollback = sub.add_parser("rollback-config")
    rollback.add_argument("backup_id")
    install_cmd = sub.add_parser("install")
    install_cmd.add_argument("bundle")
    install_cmd.add_argument("sha256")
    install_cmd.add_argument("release")
    rollback_pkg = sub.add_parser("rollback-install")
    rollback_pkg.add_argument("backup_id")
    rollback_pkg.add_argument("release")
    args = parser.parse_args(argv)
    try:
        if args.action == "configure":
            backup_id = configure()
            print("MCP_CORE_OAUTH_CONFIGURED backup=" + backup_id)
        elif args.action == "rollback-config":
            rollback_config(args.backup_id)
            print("MCP_CORE_OAUTH_ROLLED_BACK backup=" + args.backup_id)
        elif args.action == "install":
            backup_id = install(args.bundle, args.sha256, args.release)
            print("MCP_RUNTIME_INSTALLED release=" + args.release + " backup=" + backup_id)
        else:
            rollback_install(args.backup_id, args.release)
            print("MCP_RUNTIME_ROLLED_BACK release=" + args.release + " backup=" + args.backup_id)
        return 0
    except OperationError as exc:
        code = str(exc)
        if re.fullmatch(r"[a-z0-9_]{1,96}", code):
            print("MCP_HOST_OPERATION_FAILED code=" + code, file=sys.stderr)
        else:
            print("MCP_HOST_OPERATION_FAILED", file=sys.stderr)
        return 1
    except (OSError, ValueError, json.JSONDecodeError,
            tarfile.TarError, subprocess.SubprocessError):
        print("MCP_HOST_OPERATION_FAILED", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
