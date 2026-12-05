"""Independent, bounded administrative bootstrap (no lifecycle service required).

This module deliberately has no network listener. The caller supplies only a
signed manifest ID and an approval reference; paths, unit names and commands
are fixed here. The first use still requires a separately approved OS-admin
invocation and an independently provisioned trust store/artifact package.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
from typing import Callable

from .bootstrap_contract import (
    BOOTSTRAP_BACKUP_ROOT,
    BOOTSTRAP_TARGET_MODES,
    BOOTSTRAP_TARGET_OWNERS,
    BOOTSTRAP_TARGETS,
    BootstrapApprovalVerifier,
    BootstrapArtifactReader,
    BootstrapManifest,
    BootstrapTrustStore,
)
from .service import FlockDeploymentLock, LifecycleError


_MAX_TARGET_BYTES = 8 * 1024 * 1024
_SYSTEMD_UNIT = "47flare-host-lifecycle.target"
_REQUIRED_ACTIVE_UNITS = (
    "47flare-core-standalone.service",
    _SYSTEMD_UNIT,
    "47flare-host-lifecycle-core-control.service",
    "47flare-host-lifecycle-gateway.service",
    "47flare-host-lifecycle.service",
    "47flare-host-lifecycle-audit-retry.timer",
)


@dataclass(frozen=True)
class BootstrapResult:
    status: str
    request_id: str
    manifest_id: str
    backup_id: str


class FixedBootstrapFilesystem:
    """Filesystem adapter with closed target IDs and fixed private state roots."""

    def __init__(self):
        self.targets = {key: Path(value) for key, value in BOOTSTRAP_TARGETS.items()}
        self.backup_root = Path(BOOTSTRAP_BACKUP_ROOT)

    @staticmethod
    def owner_ids(target_id: str) -> tuple[int, int]:
        uid, group = BOOTSTRAP_TARGET_OWNERS[target_id]
        if isinstance(group, str):
            import grp
            try:
                gid = grp.getgrnam(group).gr_gid
            except KeyError:
                raise LifecycleError("host_bootstrap_service_group_missing") from None
            return uid, gid
        return uid, group

    @staticmethod
    def _require_safe_parent(path: Path, target_id: str | None = None) -> None:
        # Two private MCP EnvironmentFiles live in the already-private Core
        # instance directory. The directory is intentionally owned by the
        # Core service; root may atomically replace only these fixed targets.
        service_private_parent = (
            target_id in {"core_mcp_env", "mcp_service_env"}
            and path.parent == Path("/opt/47flare-core-standalone/instance")
        )
        service_gid = None
        service_uid = None
        if service_private_parent:
            try:
                import grp
                import pwd
                service_gid = grp.getgrnam("flarecore").gr_gid
                service_uid = pwd.getpwnam("flarecore").pw_uid
            except KeyError:
                raise LifecycleError("host_bootstrap_service_group_missing") from None
        cursor = Path(path.anchor)
        for part in path.parent.parts[1:]:
            cursor /= part
            try:
                info = cursor.stat(follow_symlinks=False)
            except OSError:
                raise LifecycleError("host_bootstrap_parent_unavailable") from None
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise LifecycleError("host_bootstrap_parent_invalid")
            mode = stat.S_IMODE(info.st_mode)
            private_core_dir = (service_private_parent and cursor == path.parent
                                and info.st_uid == service_uid and info.st_gid == service_gid
                                and mode == 0o700)
            if not private_core_dir and (info.st_uid != 0 or mode & 0o022):
                raise LifecycleError("host_bootstrap_parent_permissions_invalid")

    @staticmethod
    def _read_target(path: Path, max_size: int = _MAX_TARGET_BYTES) -> tuple[bytes, int, int, int] | None:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError:
            raise LifecycleError("host_bootstrap_target_unavailable") from None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                    or info.st_size > max_size):
                raise LifecycleError("host_bootstrap_target_invalid")
            chunks, remaining = [], info.st_size
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    raise LifecycleError("host_bootstrap_target_invalid")
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks), stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid
        finally:
            os.close(fd)

    def read(self, target_id: str) -> tuple[bytes, int, int, int] | None:
        path = self.targets.get(target_id)
        if path is None:
            raise LifecycleError("host_bootstrap_target_invalid")
        self._require_safe_parent(path, target_id)
        max_size = 100 * 1024 * 1024 if target_id == "mcp_bundle" else _MAX_TARGET_BYTES
        return self._read_target(path, max_size)

    def _atomic_write(self, path: Path, payload: bytes, mode: int, uid: int, gid: int) -> None:
        target_id = next((key for key, value in self.targets.items() if value == path), None)
        self._require_safe_parent(path, target_id)
        temp = path.parent / ("." + path.name + ".bootstrap-" + secrets.token_hex(16))
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(temp, flags, 0o600)
        try:
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                temp.unlink()
            except OSError:
                pass
            raise LifecycleError("host_bootstrap_write_failed") from None
        else:
            os.close(fd)
        try:
            os.replace(temp, path)
        except OSError:
            try:
                temp.unlink()
            except OSError:
                pass
            raise LifecycleError("host_bootstrap_atomic_replace_failed") from None
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def prepare_backup(self, request_id: str) -> tuple[Path, dict]:
        root = self.backup_root
        self._require_safe_parent(root / "sentinel")
        info = root.stat(follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise LifecycleError("host_bootstrap_backup_root_invalid")
        backup_id = request_id
        directory = root / backup_id
        snapshots = {}
        payloads = {}
        for target_id in BOOTSTRAP_TARGETS:
            current = self.read(target_id)
            if current is None:
                snapshots[target_id] = {"present": False}
                continue
            payload, mode, uid, gid = current
            payloads[target_id] = payload
            snapshots[target_id] = {"present": True, "mode": mode, "uid": uid, "gid": gid,
                                    "sha256": hashlib.sha256(payload).hexdigest()}
        created = False
        try:
            directory.mkdir(mode=0o700)
            created = True
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                                    os.O_CLOEXEC)
            try:
                os.fchown(directory_fd, 0, 0)
                os.fchmod(directory_fd, 0o700)
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            self._write_state(directory, {"status": "preparing", "request_id": request_id,
                                         "targets": snapshots, "touched": []})
            root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(root_fd)
            finally:
                os.close(root_fd)
            for target_id, payload in payloads.items():
                backup_file = directory / (target_id + ".bak")
                fd = os.open(backup_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    os.fchown(fd, 0, 0)
                    os.fchmod(fd, 0o600)
                    view = memoryview(payload)
                    while view:
                        written = os.write(fd, view)
                        view = view[written:]
                    os.fsync(fd)
                finally:
                    os.close(fd)
            self._write_state(directory, {"status": "prepared", "request_id": request_id,
                                          "targets": snapshots, "touched": []})
        except Exception:
            if created:
                try:
                    info = directory.stat(follow_symlinks=False)
                    if (stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                            and stat.S_IMODE(info.st_mode) == 0o700):
                        self._write_state(directory, {"status": "backup_incomplete",
                                                      "request_id": request_id,
                                                      "targets": snapshots, "touched": []})
                except Exception:
                    pass
            raise LifecycleError("host_bootstrap_backup_prepare_failed") from None
        return directory, snapshots

    @staticmethod
    def _atomic_json(path: Path, state: dict) -> None:
        payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("ascii")
        directory = path.parent
        temp = directory / ("." + path.name + "." + secrets.token_hex(8))
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                temp.unlink()
            except OSError:
                pass
            raise LifecycleError("host_bootstrap_state_write_failed") from None
        else:
            os.close(fd)
        try:
            os.replace(temp, path)
            dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            try:
                temp.unlink()
            except OSError:
                pass
            raise LifecycleError("host_bootstrap_state_write_failed") from None

    @classmethod
    def _write_state(cls, directory: Path, state: dict) -> None:
        cls._atomic_json(directory / "recovery.json", state)

    @staticmethod
    def read_state(directory: Path) -> dict:
        try:
            parent_info = directory.stat(follow_symlinks=False)
            if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0
                    or stat.S_IMODE(parent_info.st_mode) != 0o700):
                raise LifecycleError("host_bootstrap_recovery_record_invalid")
        except LifecycleError:
            raise
        except OSError:
            raise LifecycleError("host_bootstrap_recovery_record_invalid") from None
        path = directory / "recovery.json"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 65536):
                    raise LifecycleError("host_bootstrap_recovery_record_invalid")
                raw = os.read(fd, info.st_size + 1)
            finally:
                os.close(fd)
            value = json.loads(raw.decode("ascii"))
            if not isinstance(value, dict):
                raise ValueError
            return value
        except LifecycleError:
            raise
        except Exception:
            raise LifecycleError("host_bootstrap_recovery_record_invalid") from None

    def write_target(self, target_id: str, payload: bytes) -> None:
        path = self.targets.get(target_id)
        if path is None:
            raise LifecycleError("host_bootstrap_target_invalid")
        uid, gid = self.owner_ids(target_id)
        self._atomic_write(path, payload, BOOTSTRAP_TARGET_MODES[target_id], uid, gid)

    def restore(self, directory: Path, target_id: str, snapshot: dict) -> None:
        path = self.targets[target_id]
        if not snapshot["present"]:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return
        backup = directory / (target_id + ".bak")
        payload = backup.read_bytes()
        if hashlib.sha256(payload).hexdigest() != snapshot["sha256"]:
            raise LifecycleError("host_bootstrap_backup_corrupt")
        self._atomic_write(path, payload, snapshot["mode"], snapshot["uid"], snapshot["gid"])

class HostBootstrapExecutor:
    """One-shot OS-admin bootstrap with signed artifacts and recoverable writes."""

    def __init__(self, *, trust: BootstrapTrustStore, approval: BootstrapApprovalVerifier,
                 artifacts: BootstrapArtifactReader, lock=None, filesystem=None,
                 command: Callable[[list[str]], None] | None = None):
        self._trust = trust
        self._approval = approval
        self._artifacts = artifacts
        self._lock = lock or FlockDeploymentLock()
        self._fs = filesystem or FixedBootstrapFilesystem()
        self._command = command or self._fixed_command

    @staticmethod
    def _fixed_command(argv: list[str]) -> None:
        allowed = {("/usr/bin/systemctl", "daemon-reload"),
                   ("/usr/bin/systemctl", "restart", "47flare-core-standalone.service"),
                   ("/usr/bin/systemctl", "stop", _SYSTEMD_UNIT),
                   ("/usr/bin/systemctl", "disable", _SYSTEMD_UNIT),
                   ("/usr/bin/systemctl", "enable", _SYSTEMD_UNIT),
                   ("/usr/bin/systemctl", "restart", _SYSTEMD_UNIT)}
        allowed.update(("/usr/bin/systemctl", "is-active", "--quiet", unit)
                       for unit in _REQUIRED_ACTIVE_UNITS)
        if not isinstance(argv, list) or tuple(argv) not in allowed:
            raise LifecycleError("host_bootstrap_command_invalid")
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise LifecycleError("host_bootstrap_systemd_failed") from None
        if result.returncode:
            raise LifecycleError("host_bootstrap_systemd_failed")

    def _verify_manifest(self, approval_reference: str, manifest: BootstrapManifest,
                         request_id: str) -> None:
        if (self._trust is None or self._approval is None
                or not manifest.signing_key_id or not manifest.signature
                or not self._trust.verify(manifest.signing_key_id, manifest.signature,
                                          manifest.signed_bytes())):
            raise LifecycleError("host_bootstrap_signature_invalid")
        if not self._approval.verify(approval_reference, manifest, request_id):
            raise LifecycleError("host_bootstrap_approval_denied")

    def _restore(self, backup_dir: Path, snapshots: dict, touched: list[str],
                 service_start_requested: bool = False,
                 candidate_sha256: dict | None = None) -> None:
        unit_touched = False
        if service_start_requested:
            self._command(["/usr/bin/systemctl", "stop", _SYSTEMD_UNIT])
            self._command(["/usr/bin/systemctl", "disable", _SYSTEMD_UNIT])
        candidate_sha256 = candidate_sha256 or {}
        # A recoverer may remove only bytes this transaction could have placed,
        # or leave a target already restored to its captured baseline. This
        # prevents recovery from overwriting an unrelated later administrator
        # change made outside the shared lock.
        for target_id in touched:
            observed = self._fs.read(target_id)
            snapshot = snapshots[target_id]
            if observed is None:
                if snapshot["present"]:
                    raise LifecycleError("host_bootstrap_recovery_state_drift")
                continue
            observed_hash = hashlib.sha256(observed[0]).hexdigest()
            is_baseline = (snapshot["present"] and observed_hash == snapshot["sha256"]
                           and observed[1] == snapshot["mode"]
                           and observed[2] == snapshot["uid"]
                           and observed[3] == snapshot["gid"])
            expected_candidate = candidate_sha256.get(target_id)
            candidate_uid, candidate_gid = self._fs.owner_ids(target_id)
            is_candidate = (isinstance(expected_candidate, str)
                            and observed_hash == expected_candidate
                            and observed[1] == BOOTSTRAP_TARGET_MODES[target_id]
                            and observed[2] == candidate_uid and observed[3] == candidate_gid)
            if not (is_baseline or is_candidate):
                raise LifecycleError("host_bootstrap_recovery_state_drift")
        for target_id in reversed(touched):
            self._fs.restore(backup_dir, target_id, snapshots[target_id])
            unit_touched = unit_touched or target_id == "systemd_unit"
        if unit_touched:
            self._command(["/usr/bin/systemctl", "daemon-reload"])
        if service_start_requested:
            self._command(["/usr/bin/systemctl", "restart", "47flare-core-standalone.service"])
        for target_id in touched:
            observed = self._fs.read(target_id)
            expected = snapshots[target_id]
            if not expected["present"]:
                if observed is not None:
                    raise LifecycleError("host_bootstrap_restore_verification_failed")
                continue
            if (observed is None or hashlib.sha256(observed[0]).hexdigest() != expected["sha256"]
                    or observed[1] != expected["mode"] or observed[2] != expected["uid"]
                    or observed[3] != expected["gid"]):
                raise LifecycleError("host_bootstrap_restore_verification_failed")

    def _verify_state_targets(self, state: dict, *, installed: bool) -> None:
        hashes = state.get("target_sha256", {}) if installed else {}
        snapshots = state.get("targets", {})
        for target_id in BOOTSTRAP_TARGETS:
            observed = self._fs.read(target_id)
            if installed:
                expected_hash = hashes.get(target_id)
                expected_mode = BOOTSTRAP_TARGET_MODES[target_id]
                expected_owner = self._fs.owner_ids(target_id)
                if (observed is None or expected_hash is None
                        or hashlib.sha256(observed[0]).hexdigest() != expected_hash
                        or observed[1] != expected_mode or observed[2:] != expected_owner):
                    raise LifecycleError("host_bootstrap_installed_state_drift")
            else:
                expected = snapshots.get(target_id)
                if not isinstance(expected, dict):
                    raise LifecycleError("host_bootstrap_recovery_record_invalid")
                if not expected["present"]:
                    if observed is not None:
                        raise LifecycleError("host_bootstrap_recovery_state_drift")
                elif (observed is None or hashlib.sha256(observed[0]).hexdigest() != expected["sha256"]
                      or observed[1] != expected["mode"] or observed[2] != expected["uid"]
                      or observed[3] != expected["gid"]):
                    raise LifecycleError("host_bootstrap_recovery_state_drift")

    def recover(self, request_id: str) -> BootstrapResult:
        if os.name != "posix" or os.geteuid() != 0 or not re.fullmatch(r"[0-9a-f]{32}", request_id):
            raise LifecycleError("host_bootstrap_recovery_request_invalid")
        with self._lock.exclusive():
            backup_dir = self._fs.backup_root / request_id
            state = self._fs.read_state(backup_dir)
            if state.get("request_id") != request_id:
                raise LifecycleError("host_bootstrap_recovery_record_invalid")
            if state.get("status") == "succeeded":
                self._verify_state_targets(state, installed=True)
                self._command(["/usr/bin/systemctl", "is-active", "--quiet", _SYSTEMD_UNIT])
                for unit in _REQUIRED_ACTIVE_UNITS[1:]:
                    self._command(["/usr/bin/systemctl", "is-active", "--quiet", unit])
                return BootstrapResult("succeeded", request_id,
                                       state.get("manifest_id", "unknown"), request_id)
            if state.get("status") in {"rolled_back", "recovered"}:
                self._verify_state_targets(state, installed=False)
                return BootstrapResult(state["status"], request_id,
                                       state.get("manifest_id", "unknown"), request_id)
            if state.get("status") not in {"preparing", "backup_incomplete", "prepared",
                                           "applying", "recovery_required"}:
                raise LifecycleError("host_bootstrap_recovery_state_invalid")
            snapshots = state.get("targets")
            touched = state.get("touched", [])
            if (not isinstance(snapshots, dict) or set(snapshots) != set(BOOTSTRAP_TARGETS)
                    or not isinstance(touched, list) or any(t not in BOOTSTRAP_TARGETS for t in touched)):
                raise LifecycleError("host_bootstrap_recovery_record_invalid")
            candidate_hashes = state.get("target_sha256", {})
            if touched and (not isinstance(candidate_hashes, dict)
                            or set(candidate_hashes) != set(BOOTSTRAP_TARGETS)
                            or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                                   for value in candidate_hashes.values())):
                raise LifecycleError("host_bootstrap_recovery_record_invalid")
            try:
                if state.get("status") in {"preparing", "backup_incomplete"}:
                    if touched:
                        raise LifecycleError("host_bootstrap_recovery_record_invalid")
                    self._verify_state_targets(state, installed=False)
                    self._fs._write_state(backup_dir, state | {"status": "recovered"})
                    return BootstrapResult("recovered", request_id,
                                           state.get("manifest_id", "unknown"), request_id)
                self._restore(backup_dir, snapshots, touched,
                              bool(state.get("service_start_requested")), candidate_hashes)
                self._fs._write_state(backup_dir, state | {
                    "status": "recovered", "request_id": request_id,
                    "manifest_id": state.get("manifest_id", "unknown"),
                    "targets": snapshots, "touched": touched,
                    "recovery_reason": None,
                })
            except Exception as recovery_error:
                try:
                    recovery_reason = getattr(recovery_error, "code",
                                              "host_bootstrap_recovery_failed")
                    if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", recovery_reason):
                        recovery_reason = "host_bootstrap_recovery_failed"
                    self._fs._write_state(backup_dir, state | {
                        "status": "recovery_required",
                        "original_reason": state.get("original_reason",
                                                      "host_bootstrap_interrupted"),
                        "recovery_reason": recovery_reason,
                    })
                except Exception:
                    pass
                raise LifecycleError("host_bootstrap_recovery_required") from None
            return BootstrapResult("recovered", request_id,
                                   state.get("manifest_id", "unknown"), request_id)

    def install(self, *, approval_reference: str, manifest: BootstrapManifest, request_id: str) -> BootstrapResult:
        from .bootstrap_contract import BootstrapIntent
        intent = BootstrapIntent.parse({"manifest_id": manifest.manifest_id,
                                        "approval_reference": approval_reference,
                                        "request_id": request_id})
        if os.name != "posix" or os.geteuid() != 0:
            raise LifecycleError("host_bootstrap_admin_required")
        if not re.fullmatch(r"[0-9a-f]{32}", request_id):
            raise LifecycleError("host_bootstrap_request_invalid")
        self._verify_manifest(approval_reference, manifest, request_id)
        payloads = {target_id: self._artifacts.read(intent.manifest_id, target_id)
                    for target_id in BOOTSTRAP_TARGETS}
        for target_id, payload in payloads.items():
            target_limit = 100 * 1024 * 1024 if target_id == "mcp_bundle" else _MAX_TARGET_BYTES
            if (not isinstance(payload, bytes) or len(payload) > target_limit
                    or hashlib.sha256(payload).hexdigest() != manifest.target_sha256[target_id]):
                raise LifecycleError("host_bootstrap_artifact_hash_mismatch")
        with self._lock.exclusive():
            self._verify_manifest(approval_reference, manifest, request_id)
            for target_id in BOOTSTRAP_TARGETS:
                current = self._fs.read(target_id)
                # This channel is strictly first-boot provisioning. Updates and
                # replacements belong to the separately authorized lifecycle API.
                if current is not None or manifest.predecessor_sha256[target_id]:
                    raise LifecycleError("host_bootstrap_predecessor_mismatch")
            try:
                backup_dir, snapshots = self._fs.prepare_backup(request_id)
            except LifecycleError:
                raise
            except Exception:
                raise LifecycleError("host_bootstrap_backup_prepare_failed") from None
            touched = []
            service_start_requested = False
            try:
                for target_id in BOOTSTRAP_TARGETS:
                    touched.append(target_id)
                    self._fs._write_state(backup_dir, {
                        "status": "applying", "request_id": request_id,
                        "manifest_id": manifest.manifest_id, "targets": snapshots,
                        "touched": touched,
                        "target_sha256": dict(manifest.target_sha256),
                    })
                    self._fs.write_target(target_id, payloads[target_id])
                    current = self._fs.read(target_id)
                    if (current is None or hashlib.sha256(current[0]).hexdigest()
                            != manifest.target_sha256[target_id]
                            or current[1] != BOOTSTRAP_TARGET_MODES[target_id]
                            or current[2:] != self._fs.owner_ids(target_id)):
                        raise LifecycleError("host_bootstrap_postwrite_verification_failed")
                self._command(["/usr/bin/systemctl", "daemon-reload"])
                self._fs._write_state(backup_dir, {
                    "status": "applying", "request_id": request_id,
                    "manifest_id": manifest.manifest_id, "targets": snapshots,
                    "touched": touched, "target_sha256": dict(manifest.target_sha256),
                    "service_start_requested": True,
                })
                service_start_requested = True
                self._command(["/usr/bin/systemctl", "restart", "47flare-core-standalone.service"])
                self._command(["/usr/bin/systemctl", "enable", _SYSTEMD_UNIT])
                self._command(["/usr/bin/systemctl", "restart", _SYSTEMD_UNIT])
                self._command(["/usr/bin/systemctl", "is-active", "--quiet", _SYSTEMD_UNIT])
                for unit in _REQUIRED_ACTIVE_UNITS[1:]:
                    self._command(["/usr/bin/systemctl", "is-active", "--quiet", unit])
                self._fs._write_state(backup_dir, {
                    "manifest_id": manifest.manifest_id, "source_commit": manifest.source_commit,
                    "status": "succeeded", "backup_id": request_id,
                    "target_sha256": dict(manifest.target_sha256), "archive_hash_attested": False,
                    "targets": snapshots, "touched": touched,
                })
                return BootstrapResult("succeeded", request_id, manifest.manifest_id, request_id)
            except Exception as original:
                try:
                    self._restore(backup_dir, snapshots, touched,
                              service_start_requested, dict(manifest.target_sha256))
                except Exception as recovery_error:
                    try:
                        recovery_reason = getattr(recovery_error, "code",
                                                  "host_bootstrap_recovery_failed")
                        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", recovery_reason):
                            recovery_reason = "host_bootstrap_recovery_failed"
                        self._fs._write_state(backup_dir, {
                            "status": "recovery_required", "request_id": request_id,
                            "original_reason": getattr(original, "code", "host_bootstrap_failed"),
                            "recovery_reason": recovery_reason,
                            "targets": snapshots, "touched": touched,
                            "target_sha256": dict(manifest.target_sha256),
                            "service_start_requested": service_start_requested,
                        })
                    except Exception:
                        pass
                    raise LifecycleError("host_bootstrap_recovery_required") from None
                try:
                    self._fs._write_state(backup_dir, {
                        "status": "rolled_back", "request_id": request_id,
                        "manifest_id": manifest.manifest_id,
                        "original_reason": getattr(original, "code", "host_bootstrap_failed"),
                        "targets": snapshots, "touched": touched,
                        "service_start_requested": service_start_requested,
                    })
                except Exception:
                    raise LifecycleError("host_bootstrap_recovery_required") from None
                raise LifecycleError("host_bootstrap_failed_rolled_back") from None
