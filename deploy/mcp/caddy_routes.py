#!/usr/bin/env python3
"""Narrow, reversible Caddy route update for the two Mission Control vhosts."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


SITES = {
    "mc.47flare.com": Path("/etc/caddy/sites/mc.47flare.com.caddy"),
    "core.47flare.com": Path("/etc/caddy/sites/core.47flare.com.caddy"),
}
BACKUPS = Path("/var/lib/47flare-mcp/caddy-backups")
LOCK = Path("/run/lock/47flare-mcp-caddy.lock")
MARKER = "# ATLAS-MCP-M2-ROUTES"
OAUTH_DIAGNOSTIC_MARKER = "# ATLAS-MCP-OAUTH-DIAGNOSTICS"
SAFE_BACKUP = re.compile(r"mcp-caddy-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z")


class RouteUpdateError(RuntimeError):
    pass


@contextlib.contextmanager
def operation_lock():
    # Global deployment lock is always acquired before the local Caddy lock.
    from core.deployment_lock import DeploymentLockError, deployment_lock
    try:
        with deployment_lock("exclusive", timeout=0):
            with _caddy_operation_lock():
                yield
    except DeploymentLockError as exc:
        code = "caddy_update_busy" if exc.code == "deployment_lock_busy" else "caddy_global_lock_unavailable"
        raise RouteUpdateError(code) from None


@contextlib.contextmanager
def _caddy_operation_lock():
    import fcntl
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RouteUpdateError("caddy_lock_not_regular")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RouteUpdateError("caddy_update_busy") from exc
        yield
    finally:
        os.close(fd)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def additions(host: str) -> str:
    if host == "mc.47flare.com":
        return f"""        {MARKER} BEGIN
        @mcp_resource path /mcp /mcp/*
        handle @mcp_resource {{
            reverse_proxy 192.168.1.100:18771 {{
                header_up Host {{http.request.host}}
                header_up -Proxy-Authorization
                header_up -Forwarded
                header_up -X-Real-IP
                header_up X-Forwarded-For {{http.request.remote.host}}
                header_up X-Forwarded-Proto https
                header_up X-Forwarded-Host {{host}}
            }}
        }}
        {MARKER} END

"""
    if host == "core.47flare.com":
        return f"""        {MARKER} BEGIN
        @mcp_core path /oauth/introspect /oauth/mcp/v1/tools/*
        handle @mcp_core {{
            reverse_proxy 192.168.1.100:18770 {{
                header_up Host {{http.request.host}}
                header_up -Proxy-Authorization
                header_up -Forwarded
                header_up -X-Real-IP
                header_up X-Forwarded-For {{http.request.remote.host}}
                header_up X-Forwarded-Proto https
                header_up X-Forwarded-Host {{host}}
            }}
        }}
        {MARKER} END

"""
    raise RouteUpdateError("caddy_host_not_allowlisted")


def oauth_diagnostic_additions(host: str) -> str:
    if host != "mc.47flare.com":
        return ""
    return f'''        {OAUTH_DIAGNOSTIC_MARKER} BEGIN
        @oauth_diagnostics path /oauth/authorize /oauth/token
        @not_oauth_diagnostics not path /oauth/authorize /oauth/token
        log
        log_skip @not_oauth_diagnostics
        log_append @oauth_diagnostics <oauth_path {{http.request.uri.path}}
        log_append @oauth_diagnostics oauth_flow_id {{http.response.header.X-47Flare-Correlation-ID}}
        log_append @oauth_diagnostics oauth_stage {{http.response.header.X-47Flare-OAuth-Response-Stage}}
        log_append @oauth_diagnostics oauth_redirect_target {{http.response.header.X-47Flare-OAuth-Redirect-Target}}
        log_append @oauth_diagnostics oauth_redirect_path {{http.response.header.X-47Flare-OAuth-Redirect-Path}}
        log_append @oauth_diagnostics oauth_query_keys {{http.response.header.X-47Flare-OAuth-Query-Keys}}
        log {{
            format filter {{
                request>uri replace "/oauth-endpoint"
                request>headers delete
                request>remote_ip delete
                request>client_ip delete
                resp_headers delete
            }}
        }}
        {OAUTH_DIAGNOSTIC_MARKER} END

'''


def patched_text(host: str, original: str) -> str:
    newline = "\r\n" if "\r\n" in original else "\n"
    normalized = original.replace("\r\n", "\n")
    if not normalized.startswith(host + " {\n"):
        raise RouteUpdateError("caddy_site_identity_mismatch")
    updated = normalized
    if MARKER in updated:
        expected_routes = additions(host)
        if expected_routes not in updated:
            raise RouteUpdateError("caddy_mcp_marker_conflict")
    else:
        anchor = "        handle {\n            reverse_proxy 192.168.1.100:18770 {"
        if updated.count(anchor) != 1:
            raise RouteUpdateError("caddy_expected_core_fallback_missing")
        updated = updated.replace(anchor, additions(host) + anchor, 1)

    diagnostic_block = oauth_diagnostic_additions(host)
    if diagnostic_block:
        if OAUTH_DIAGNOSTIC_MARKER in updated:
            if diagnostic_block not in updated:
                raise RouteUpdateError("caddy_oauth_diagnostic_marker_conflict")
        else:
            if re.search(r"(?m)^\s*(?:log|log_skip|log_append|log_level)\b", updated):
                raise RouteUpdateError("caddy_access_logging_already_configured")
            site_open = host + " {\n"
            if updated.count(site_open) != 1:
                raise RouteUpdateError("caddy_site_identity_mismatch")
            updated = updated.replace(site_open, site_open + diagnostic_block, 1)
    elif OAUTH_DIAGNOSTIC_MARKER in updated:
        raise RouteUpdateError("caddy_oauth_diagnostic_host_conflict")
    return updated.replace("\n", newline)


def _read_current() -> dict[str, tuple[bytes, os.stat_result]]:
    result = {}
    for host, path in SITES.items():
        if path.is_symlink() or not path.is_file():
            raise RouteUpdateError("caddy_site_file_invalid")
        info = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
            raise RouteUpdateError("caddy_site_file_owner_invalid")
        data = path.read_bytes()
        try:
            data.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise RouteUpdateError("caddy_site_encoding_invalid") from exc
        result[host] = (data, info)
    return result


def _backup(files: dict[str, tuple[bytes, os.stat_result]]) -> tuple[str, Path]:
    backup_id = "mcp-caddy-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + os.urandom(4).hex()
    BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(BACKUPS.parent, 0o700)
    os.chmod(BACKUPS, 0o700)
    directory = BACKUPS / backup_id
    directory.mkdir(mode=0o700)
    manifest = {"format": 1, "backup_id": backup_id, "files": {}}
    for host, (data, _) in files.items():
        name = host + ".caddy"
        target = directory / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        manifest["files"][name] = digest(data)
    (directory / "manifest.json").write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(directory / "manifest.json", 0o600)
    return backup_id, directory


def _atomic_write(path: Path, data: bytes, info: os.stat_result) -> None:
    if path.is_symlink() or not path.is_file():
        raise RouteUpdateError("caddy_site_file_changed")
    fd = os.open(path.parent / ("." + path.name + ".mcp-tmp"),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, stat.S_IMODE(info.st_mode))
    temp = path.parent / ("." + path.name + ".mcp-tmp")
    try:
        os.fchown(fd, info.st_uid, info.st_gid)
        os.fchmod(fd, stat.S_IMODE(info.st_mode))
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        temp.unlink(missing_ok=True)
        raise


def _run(*args: str) -> None:
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise RouteUpdateError("caddy_operation_failed")


def _health(url: str, expected: int, require_metadata: bool = False) -> bool:
    request = Request(url, method="GET")
    try:
        with urlopen(request, timeout=12) as response:
            status = response.status
            header = response.headers.get("WWW-Authenticate", "")
    except HTTPError as exc:
        status = exc.code
        header = exc.headers.get("WWW-Authenticate", "")
    except (OSError, URLError):
        return False
    return status == expected and (not require_metadata or "resource_metadata=" in header)


def _validate_and_reload() -> None:
    _run("caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile")
    _run("systemctl", "reload", "caddy")
    _run("systemctl", "is-active", "--quiet", "caddy")


def apply() -> str:
    with operation_lock():
        current = _read_current()
        new: dict[str, bytes] = {}
        changed = 0
        for host, (data, _) in current.items():
            text = data.decode("utf-8")
            updated = patched_text(host, text).encode("utf-8")
            new[host] = updated
            changed += updated != data
        if changed == 0:
            _validate_and_reload()
            if not _health("https://mc.47flare.com/mcp", 401, True):
                raise RouteUpdateError("mcp_public_health_failed")
            return "already"
        backup_id, backup_dir = _backup(current)
        try:
            for host, (data, info) in current.items():
                if digest(SITES[host].read_bytes()) != digest(data):
                    raise RouteUpdateError("caddy_site_concurrent_change")
                _atomic_write(SITES[host], new[host], info)
            _validate_and_reload()
            if not _health("https://mc.47flare.com/core/health", 200):
                raise RouteUpdateError("mc_core_health_failed")
            if not _health("https://core.47flare.com/core/health", 200):
                raise RouteUpdateError("core_health_failed")
            if not _health("https://mc.47flare.com/mcp", 401, True):
                raise RouteUpdateError("mcp_public_health_failed")
        except Exception:
            _restore(backup_id)
            raise
        return backup_id


def _restore(backup_id: str) -> None:
    if not SAFE_BACKUP.fullmatch(backup_id):
        raise RouteUpdateError("caddy_backup_id_invalid")
    directory = BACKUPS / backup_id
    if directory.is_symlink() or not directory.is_dir():
        raise RouteUpdateError("caddy_backup_missing")
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("backup_id") != backup_id or set(manifest.get("files", {})) != {
            "mc.47flare.com.caddy", "core.47flare.com.caddy"}:
        raise RouteUpdateError("caddy_backup_manifest_invalid")
    originals: dict[str, tuple[bytes, os.stat_result]] = {}
    for host, path in SITES.items():
        name = host + ".caddy"
        backup = directory / name
        if backup.is_symlink() or not backup.is_file():
            raise RouteUpdateError("caddy_backup_file_invalid")
        data = backup.read_bytes()
        if digest(data) != manifest["files"][name]:
            raise RouteUpdateError("caddy_backup_hash_mismatch")
        info = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
            raise RouteUpdateError("caddy_site_file_owner_invalid")
        originals[host] = (data, info)
    for host, (data, info) in originals.items():
        _atomic_write(SITES[host], data, info)
    _validate_and_reload()


def rollback(backup_id: str) -> None:
    with operation_lock():
        _restore(backup_id)
        if not _health("https://mc.47flare.com/core/health", 200):
            raise RouteUpdateError("caddy_rollback_health_failed")


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "apply":
        print("CADDY_MCP_APPLIED backup=" + apply())
        return 0
    if len(argv) == 3 and argv[1] == "rollback":
        rollback(argv[2])
        print("CADDY_MCP_ROLLED_BACK backup=" + argv[2])
        return 0
    print("usage: caddy_routes.py apply | rollback BACKUP_ID", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except (RouteUpdateError, OSError, ValueError, json.JSONDecodeError):
        print("CADDY_MCP_OPERATION_FAILED", file=sys.stderr)
        raise SystemExit(1)
