"""Laboratory-only staging and selection of pre-approved plugin wheel artifacts.

This module never invokes pip, imports plugin code, changes an interpreter's
site-packages, or accepts filesystem paths from an administrative request. The
host supplies an immutable approval catalogue and a single artifact root. A
successful operation stages a verified wheel and atomically changes a
host-owned *selection* document; a fresh composition must separately confirm
which artifact was actually applied.

It is not an OS sandbox and does not authenticate the publisher. SHA-256 and
wheel RECORD checks establish local consistency with the host's approval
catalogue only.
"""
from __future__ import annotations

import base64
import configparser
import csv
from dataclasses import asdict
import hashlib
import io
import json
import os
import re
import shutil
import stat
import tempfile
import threading
from functools import wraps
import zipfile
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import compat32
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Protocol

from .contracts import CORE_API_VERSION


class ArtifactLifecycleError(Exception):
    """Safe, sanitized lifecycle validation failure."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ArtifactApproval:
    """Host-owned metadata bound to one Forge `ApprovedArtifact` approval.

    Loader/distribution identity is carried by Forge's ApprovedArtifact;
    `python_requirements` is an additional host-approved exact package lock.
    """

    approved: Any
    python_requirements: tuple[str, ...] = ()

    @property
    def distribution_name(self) -> str:
        return self.approved.distribution_name

    @property
    def manifest_path(self) -> str:
        return self.approved.manifest_path


class LifecycleStorePort(Protocol):
    def claim_next(self, *, worker_id: str) -> Any | None: ...
    def transition(self, operation_id: str, *, expected_state: str,
                   expected_revision: int, new_state: str,
                   error_code: str | None = None,
                   result_artifact_id: str | None = None) -> Any: ...
    def get(self, operation_id: str) -> Any | None: ...
    def recoverable(self, *, limit: int = 100) -> tuple[Any, ...]: ...
    def claim_recovery(self, operation_id: str, *, worker_id: str,
                       expected_revision: int) -> Any: ...


class EnvironmentInstallerPort(Protocol):
    def install(self, registration: ArtifactApproval, staged_wheel: Path,
                operation_id: str) -> str: ...
    def verify_slot(self, registration: ArtifactApproval, slot: Path) -> bool: ...


def _operation_locked(method):
    """Guard every artifact journal/pointer mutation with the host lock."""
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        from .deployment_lock import DeploymentLockError, deployment_lock
        from .plugin_operation_lock import PluginOperationLock
        root = Path(self.operation_lock_root).resolve()
        production_root = Path("/opt/47flare-core-standalone/instance")
        from contextlib import nullcontext
        global_guard = (deployment_lock("shared", timeout=0)
                        if root == production_root else nullcontext())
        try:
            with global_guard:
                with PluginOperationLock(
                        self.operation_lock_root, timeout=0,
                        owner="plugin_artifact_lifecycle").exclusive():
                    return method(self, *args, **kwargs)
        except DeploymentLockError as exc:
            code = ("plugin_operation_busy" if exc.code == "deployment_lock_busy"
                    else "host_operation_lock_unavailable")
            raise ArtifactLifecycleError(code) from None
    return wrapped


_ID = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_VERSION = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9._+!-]*)$")
_ENTRY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
_ALLOWED_STATES = {"claimed", "staging", "staged", "promoting", "promoted", "composing"}
_TERMINAL_STATES = {"succeeded", "failed"}
_MAX_MEMBERS = 4096
_MAX_UNCOMPRESSED = 64 * 1024 * 1024
_MAX_ARCHIVE_SIZE = 128 * 1024 * 1024
_PROCESS_LOCKS: dict[str, threading.Lock] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()


def _canonical_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _version(value: str) -> tuple[int, int, int]:
    match = _VERSION.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ArtifactLifecycleError("invalid_version")
    return tuple(int(part) for part in match.groups())


def _safe_relpath(value: str) -> PurePosixPath:
    if (not isinstance(value, str) or not value or "\\" in value
            or "\x00" in value or ":" in value or value.startswith("/")
            or re.match(r"^[A-Za-z]:", value)):
        raise ArtifactLifecycleError("invalid_approved_relative_path")
    raw_parts = value.split("/")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10))}
    if any(part in {"", ".", ".."} or part.endswith((".", " "))
           or any(char in part for char in '<>"|?*')
           or part.split(".", 1)[0].upper() in reserved
           for part in raw_parts):
        raise ArtifactLifecycleError("invalid_approved_relative_path")
    path = PurePosixPath(value)
    if any(part in {"", ".", ".."} for part in path.parts):
        raise ArtifactLifecycleError("invalid_approved_relative_path")
    return path


def _safe_artifact_path(root: Path, source_key: str) -> Path:
    root_real = root.resolve(strict=True)
    rel = _safe_relpath(source_key)
    candidate = root_real.joinpath(*rel.parts)
    # Reject symlink traversal at every component, even when it resolves back
    # inside root: source roots are administrator-owned immutable directories.
    current = root_real
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ArtifactLifecycleError("artifact_source_symlink")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root_real) or not resolved.is_file():
        raise ArtifactLifecycleError("artifact_source_outside_root")
    return resolved


def _assert_no_symlink_path(root: Path, path: Path) -> None:
    root_real = root.resolve(strict=True)
    try:
        rel = path.relative_to(root_real)
    except ValueError as exc:
        raise ArtifactLifecycleError("path_outside_lab_root") from exc
    current = root_real
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ArtifactLifecycleError("lab_state_symlink")


def _expected_hash(approved: Any) -> str:
    value = getattr(approved, "sha256", None)
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ArtifactLifecycleError("invalid_approved_hash")
    return value


def _approval_map(catalog: Mapping[str, ArtifactApproval]) -> dict[str, ArtifactApproval]:
    if not isinstance(catalog, Mapping):
        raise ArtifactLifecycleError("invalid_approval_catalog")
    result: dict[str, ArtifactApproval] = {}
    versions: set[tuple[str, str]] = set()
    for key, registration in catalog.items():
        approved = getattr(registration, "approved", None)
        artifact_id = getattr(approved, "artifact_id", None)
        plugin_id = getattr(approved, "plugin_id", None)
        version = getattr(approved, "version", None)
        if (not isinstance(registration, ArtifactApproval) or key != artifact_id
                or not isinstance(artifact_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", artifact_id)
                or not isinstance(plugin_id, str) or not _ID.fullmatch(plugin_id)):
            raise ArtifactLifecycleError("invalid_approval_catalog")
        _version(version)
        if _version(approved.core_api_min) > _version(approved.core_api_max):
            raise ArtifactLifecycleError("invalid_core_api_range")
        _expected_hash(approved)
        if (not isinstance(registration.distribution_name, str)
                or _canonical_name(registration.distribution_name) == ""):
            raise ArtifactLifecycleError("invalid_distribution_approval")
        _safe_relpath(getattr(approved, "source_key", None))
        if not _ENTRY.fullmatch(getattr(approved, "entry_point", "")):
            raise ArtifactLifecycleError("invalid_entry_point_approval")
        if (not isinstance(registration.manifest_path, str)
                or not isinstance(getattr(approved, "module_name", None), str)
                or not _ID.fullmatch(getattr(approved, "entry_point_name", ""))):
            raise ArtifactLifecycleError("invalid_manifest_approval")
        _safe_relpath(registration.manifest_path)
        module_name = approved.module_name
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", module_name):
            raise ArtifactLifecycleError("invalid_module_approval")
        if (approved.entry_point_name != plugin_id
                or approved.entry_point != module_name + ":create_plugin"):
            raise ArtifactLifecycleError("entry_point_approval_inconsistent")
        module_root = module_name.split(".", 1)[0]
        if not registration.manifest_path.startswith(module_root + "/"):
            raise ArtifactLifecycleError("manifest_outside_approved_module")
        for dependency in getattr(approved, "dependencies", ()):
            dependency_id = getattr(dependency, "plugin_id", None)
            dependency_version = getattr(dependency, "version", None)
            if not isinstance(dependency_id, str) or not _ID.fullmatch(dependency_id):
                raise ArtifactLifecycleError("invalid_plugin_dependency_approval")
            _version(dependency_version)
        marker = (plugin_id, version)
        if marker in versions:
            raise ArtifactLifecycleError("duplicate_plugin_version_approval")
        versions.add(marker)
        result[key] = registration
    return result


def _read_pointer(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ArtifactLifecycleError("selection_file_symlink")
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {"schema": 1, "plugins": {}}
    if len(raw) > 1024 * 1024:
        raise ArtifactLifecycleError("selection_file_too_large")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactLifecycleError("selection_file_invalid") from exc
    if (not isinstance(value, dict) or value.get("schema") != 1
            or not isinstance(value.get("plugins"), dict)):
        raise ArtifactLifecycleError("selection_file_invalid")
    for plugin_id, selected in value["plugins"].items():
        if not isinstance(plugin_id, str) or not _ID.fullmatch(plugin_id) or not isinstance(selected, dict):
            raise ArtifactLifecycleError("selection_file_invalid")
        if set(selected) != {"artifact_id", "version", "sha256", "relative_slot"}:
            raise ArtifactLifecycleError("selection_file_invalid")
        _safe_relpath(selected["relative_slot"])
        if not _SHA256.fullmatch(selected["sha256"]):
            raise ArtifactLifecycleError("selection_file_invalid")
    return value


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".g62-", suffix=".tmp", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:  # directory fsync is unavailable on some platforms
            pass
    finally:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


def _exact_python_requirements(values: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(values, tuple):
        raise ArtifactLifecycleError("python_requirements_must_be_tuple")
    seen: set[str] = set()
    normalized: list[str] = []
    for value in values:
        match = _REQ.fullmatch(value) if isinstance(value, str) else None
        if not match:
            raise ArtifactLifecycleError("python_dependency_not_exact_pin")
        name, version = match.groups()
        key = f"{_canonical_name(name)}=={version}"
        if key in seen:
            raise ArtifactLifecycleError("duplicate_python_dependency")
        seen.add(key)
        normalized.append(key)
    return tuple(sorted(normalized))


def _verify_wheel(path: Path, registration: ArtifactApproval) -> dict[str, Any]:
    approved = registration.approved
    if path.stat().st_size > _MAX_ARCHIVE_SIZE:
        raise ArtifactLifecycleError("wheel_archive_size_limit")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != _expected_hash(approved):
        raise ArtifactLifecycleError("artifact_sha256_mismatch")
    filename = path.name
    if not filename.endswith(".whl"):
        raise ArtifactLifecycleError("artifact_not_wheel")
    wheel_parts = filename[:-4].split("-")
    if len(wheel_parts) < 5:
        raise ArtifactLifecycleError("invalid_wheel_filename")
    if (_canonical_name(wheel_parts[0]) != _canonical_name(registration.distribution_name)
            or wheel_parts[1] != approved.version):
        raise ArtifactLifecycleError("wheel_filename_identity_mismatch")

    try:
        with zipfile.ZipFile(path, "r") as wheel:
            infos = wheel.infolist()
            if len(infos) == 0 or len(infos) > _MAX_MEMBERS:
                raise ArtifactLifecycleError("wheel_member_count_out_of_range")
            names: set[str] = set()
            folded_names: set[str] = set()
            total = 0
            contents: dict[str, bytes] = {}
            for info in infos:
                rel = _safe_relpath(info.filename.rstrip("/"))
                normalized = rel.as_posix()
                if info.is_dir():
                    continue
                if normalized in names:
                    raise ArtifactLifecycleError("wheel_duplicate_member")
                folded = normalized.casefold()
                if folded in folded_names:
                    raise ArtifactLifecycleError("wheel_casefold_collision")
                names.add(normalized)
                folded_names.add(folded)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ArtifactLifecycleError("wheel_symlink_member")
                if info.flag_bits & 0x1:
                    raise ArtifactLifecycleError("wheel_encrypted_member")
                if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                    raise ArtifactLifecycleError("wheel_compression_unsupported")
                total += info.file_size
                if total > _MAX_UNCOMPRESSED:
                    raise ArtifactLifecycleError("wheel_uncompressed_size_limit")
                if normalized.lower().endswith(".pth"):
                    raise ArtifactLifecycleError("wheel_pth_file_rejected")
                if normalized.lower().endswith(".pyc"):
                    raise ArtifactLifecycleError("wheel_bytecode_member_rejected")
                if info.file_size > 1024 * 1024 and info.compress_size > 0 and info.file_size / info.compress_size > 200:
                    raise ArtifactLifecycleError("wheel_compression_ratio_limit")
                contents[normalized] = wheel.read(info)
    except ArtifactLifecycleError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ArtifactLifecycleError("wheel_archive_invalid") from exc

    dist_info_dirs = {PurePosixPath(name).parts[0] for name in names
                      if ".dist-info" in PurePosixPath(name).parts[0]}
    if len(dist_info_dirs) != 1:
        raise ArtifactLifecycleError("wheel_dist_info_ambiguous")
    dist_info = next(iter(dist_info_dirs))
    if not dist_info.endswith(".dist-info"):
        raise ArtifactLifecycleError("wheel_dist_info_invalid")
    expected_dist_info = (
        f"{_canonical_name(registration.distribution_name).replace('-', '_')}-"
        f"{approved.version.replace('-', '_')}.dist-info")
    if dist_info != expected_dist_info:
        raise ArtifactLifecycleError("wheel_dist_info_identity_mismatch")
    metadata_path = f"{dist_info}/METADATA"
    wheel_path = f"{dist_info}/WHEEL"
    record_path = f"{dist_info}/RECORD"
    entry_points_path = f"{dist_info}/entry_points.txt"
    for required in (metadata_path, wheel_path, record_path, entry_points_path, registration.manifest_path):
        if required not in contents:
            raise ArtifactLifecycleError("wheel_required_file_missing")

    records: dict[str, tuple[str, str]] = {}
    try:
        rows = csv.reader(io.StringIO(contents[record_path].decode("utf-8"), newline=""))
        for row in rows:
            if len(row) != 3:
                raise ArtifactLifecycleError("wheel_record_invalid")
            record_name = _safe_relpath(row[0]).as_posix()
            if record_name in records:
                raise ArtifactLifecycleError("wheel_record_duplicate")
            records[record_name] = (row[1], row[2])
    except (UnicodeDecodeError, csv.Error) as exc:
        raise ArtifactLifecycleError("wheel_record_invalid") from exc
    if set(records) != names:
        raise ArtifactLifecycleError("wheel_record_file_set_mismatch")
    for name, data in contents.items():
        hash_spec, size_spec = records[name]
        if name == record_path and not hash_spec and not size_spec:
            continue
        if not hash_spec.startswith("sha256="):
            raise ArtifactLifecycleError("wheel_record_hash_missing_or_weak")
        expected_b64 = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        if hash_spec[7:] != expected_b64:
            raise ArtifactLifecycleError("wheel_record_hash_mismatch")
        if size_spec != str(len(data)):
            raise ArtifactLifecycleError("wheel_record_size_mismatch")

    metadata = BytesParser(policy=compat32).parsebytes(contents[metadata_path])
    if (_canonical_name(metadata.get("Name", "")) != _canonical_name(registration.distribution_name)
            or metadata.get("Version") != approved.version):
        raise ArtifactLifecycleError("wheel_metadata_identity_mismatch")
    reqs = _exact_python_requirements(tuple(metadata.get_all("Requires-Dist", [])))
    approved_reqs = _exact_python_requirements(registration.python_requirements)
    if reqs != approved_reqs:
        raise ArtifactLifecycleError("wheel_python_dependencies_mismatch")

    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(contents[entry_points_path].decode("utf-8"))
    except (UnicodeDecodeError, configparser.Error) as exc:
        raise ArtifactLifecycleError("wheel_entry_points_invalid") from exc
    group = "47flare.core.plugins"
    if parser.sections() != [group] or group not in parser or len(parser[group]) != 1:
        raise ArtifactLifecycleError("wheel_core_entry_point_set_invalid")
    entry_name, entry_value = next(iter(parser[group].items()))
    plugin_id = approved.plugin_id
    if entry_name != approved.entry_point_name or entry_value.strip() != approved.entry_point:
        raise ArtifactLifecycleError("wheel_entry_point_mismatch")

    try:
        manifest = json.loads(contents[registration.manifest_path])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactLifecycleError("wheel_manifest_invalid") from exc
    if (not isinstance(manifest, dict) or manifest.get("name") != plugin_id
            or manifest.get("version") != approved.version
            or manifest.get("entrypoint") != approved.entry_point
            or manifest.get("api_min") != approved.core_api_min
            or manifest.get("api_max") != approved.core_api_max):
        raise ArtifactLifecycleError("wheel_manifest_approval_mismatch")
    if not manifest.get("entrypoint") or manifest.get("entrypoint") != approved.entry_point:
        raise ArtifactLifecycleError("wheel_manifest_entry_point_mismatch")
    module_root = approved.module_name.split(".", 1)[0]
    module_path = approved.module_name.replace(".", "/")
    module_candidates = {module_path + ".py", module_path + "/__init__.py"}
    if len(module_candidates.intersection(contents)) != 1:
        raise ArtifactLifecycleError("wheel_entry_module_missing_or_ambiguous")
    allowed_top = {dist_info, module_root, module_root + ".py"}
    if any(PurePosixPath(name).parts[0] not in allowed_top for name in names):
        raise ArtifactLifecycleError("wheel_unexpected_top_level_member")
    approved_dependency_ids = tuple(sorted(getattr(dep, "plugin_id", "") for dep in approved.dependencies))
    manifest_dependencies = manifest.get("dependencies", ())
    if (not isinstance(manifest_dependencies, (list, tuple))
            or any(not isinstance(item, str) for item in manifest_dependencies)):
        raise ArtifactLifecycleError("wheel_plugin_dependencies_invalid")
    manifest_dependency_ids = tuple(sorted(manifest_dependencies))
    if manifest_dependency_ids != approved_dependency_ids:
        raise ArtifactLifecycleError("wheel_plugin_dependencies_mismatch")

    current = _version(CORE_API_VERSION)
    if not (_version(approved.core_api_min) <= current <= _version(approved.core_api_max)):
        raise ArtifactLifecycleError("core_api_incompatible")
    return {
        "artifact_id": approved.artifact_id,
        "plugin_id": plugin_id,
        "version": approved.version,
        "distribution_name": registration.distribution_name,
        "sha256": digest,
        "entry_point": approved.entry_point,
        "core_api_min": approved.core_api_min,
        "core_api_max": approved.core_api_max,
        "dependencies": list(approved_dependency_ids),
    }


class PluginArtifactExecutor:
    """Execute queued typed operations against an approved wheel catalogue.

    `artifact_root` and `state_root` must be separate, absolute, laboratory
    directories. This class performs no package installation or plugin import.
    """

    def __init__(self, *, catalog: Mapping[str, ArtifactApproval],
                 artifact_root: str | os.PathLike[str],
                 state_root: str | os.PathLike[str],
                 operation_store: LifecycleStorePort,
                 environment_installer: EnvironmentInstallerPort,
                 operation_lock_root: str | os.PathLike[str] | None = None,
                 core_api_version: str = CORE_API_VERSION):
        self.catalog = _approval_map(catalog)
        self.artifact_root = Path(artifact_root)
        self.state_root = Path(state_root)
        if not self.artifact_root.is_absolute() or not self.state_root.is_absolute():
            raise ArtifactLifecycleError("roots_must_be_absolute")
        self.artifact_root = self.artifact_root.resolve(strict=True)
        self.state_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.state_root = self.state_root.resolve(strict=True)
        if self.artifact_root == self.state_root or self.artifact_root.is_relative_to(self.state_root) or self.state_root.is_relative_to(self.artifact_root):
            raise ArtifactLifecycleError("artifact_and_state_roots_must_be_separate")
        self.operation_store = operation_store
        self.operation_lock_root = Path(operation_lock_root or self.state_root)
        if (not self.operation_lock_root.is_absolute()
                or self.operation_lock_root.is_symlink()
                or not self.operation_lock_root.is_dir()):
            raise ArtifactLifecycleError("operation_lock_root_invalid")
        self.operation_lock_root = self.operation_lock_root.resolve(strict=True)
        if environment_installer is None:
            raise ArtifactLifecycleError("offline_environment_installer_required")
        self.environment_installer = environment_installer
        self.core_api_version = core_api_version
        _version(core_api_version)
        # The verifier currently enforces Core API against the runtime constant;
        # reject a caller pretending to run another API version.
        if core_api_version != CORE_API_VERSION:
            raise ArtifactLifecycleError("unsupported_core_api_runtime")
        self.selection_path = self.state_root / "selection.json"
        self.applied_path = self.state_root / "applied.json"

    def validated_selection(self, *, applied: bool = False) -> dict[str, Any]:
        """Validate selected artifact identity and its immutable venv slot."""
        pointer = _read_pointer(self.applied_path if applied else self.selection_path)
        for plugin_id, selected in pointer["plugins"].items():
            artifact_id = selected.get("artifact_id")
            registration = self.catalog.get(artifact_id)
            if registration is None:
                raise ArtifactLifecycleError("selected_artifact_not_approved")
            approved = registration.approved
            expected_rel = (Path("venv-slots") / plugin_id /
                            f"{approved.version}-{approved.artifact_id}").as_posix()
            if (approved.plugin_id != plugin_id
                    or selected.get("version") != approved.version
                    or selected.get("sha256") != approved.sha256
                    or selected.get("relative_slot") != expected_rel):
                raise ArtifactLifecycleError("selected_artifact_metadata_mismatch")
            slot = self.state_root.joinpath(*_safe_relpath(expected_rel).parts)
            if slot.is_symlink() or not self.environment_installer.verify_slot(registration, slot):
                raise ArtifactLifecycleError("selected_environment_slot_invalid")
        return pointer

    @_operation_locked
    def execute_next(self, *, worker_id: str) -> dict[str, Any] | None:
        if not isinstance(worker_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", worker_id):
            raise ArtifactLifecycleError("invalid_worker_identity")
        operation = self.operation_store.claim_next(worker_id=worker_id)
        if operation is None:
            return None
        command = getattr(operation, "command", operation)
        plugin_id = _field(command, "plugin_id")
        if not isinstance(plugin_id, str) or not _ID.fullmatch(plugin_id):
            return self._fail(operation, "invalid_operation")
        # The selection document is shared by every plugin, so all mutations
        # serialize on one host-owned lock (a per-plugin lock loses updates).
        with _plugin_lock(self.state_root, "selection"):
            try:
                return self._execute_claimed(operation, command)
            except ArtifactLifecycleError as exc:
                return self._fail(operation, exc.code)
            except (OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile):
                return self._fail(operation, "artifact_operation_failed")

    def _execute_claimed(self, operation: Any, command: Any) -> dict[str, Any]:
        operation_id = _field(operation, "operation_id")
        action = _field(command, "action")
        plugin_id = _field(command, "plugin_id")
        target_id = _field(command, "target_artifact_id")
        if action not in {"install", "update", "rollback", "remove"}:
            raise ArtifactLifecycleError("unsupported_operation")
        selection = self.validated_selection()
        old_selection = selection["plugins"].get(plugin_id)
        registration = None
        if action == "remove":
            if target_id is not None:
                raise ArtifactLifecycleError("remove_must_not_select_artifact")
            if old_selection is None:
                raise ArtifactLifecycleError("plugin_not_selected")
            if _field(command, "source_artifact_id") != old_selection.get("artifact_id"):
                raise ArtifactLifecycleError("source_artifact_changed")
            self._check_no_dependents(selection, plugin_id)
            desired = dict(selection)
            desired["plugins"] = dict(selection["plugins"])
            desired["plugins"].pop(plugin_id)
            result_artifact = None
            source = None
            relative_wheel = None
        else:
            if not isinstance(target_id, str) or target_id not in self.catalog:
                raise ArtifactLifecycleError("artifact_not_approved")
            registration = self.catalog[target_id]
            approved = registration.approved
            _assert_journal_approval(operation, approved)
            if approved.plugin_id != plugin_id:
                raise ArtifactLifecycleError("artifact_plugin_mismatch")
            if action == "install" and old_selection is not None:
                raise ArtifactLifecycleError("plugin_already_selected")
            if action == "install" and _field(command, "source_artifact_id") is not None:
                raise ArtifactLifecycleError("install_source_must_be_empty")
            if action in {"update", "rollback"} and old_selection is None:
                raise ArtifactLifecycleError("plugin_not_selected")
            if (action in {"update", "rollback"}
                    and _field(command, "source_artifact_id") != old_selection.get("artifact_id")):
                raise ArtifactLifecycleError("source_artifact_changed")
            self._check_operation_lineage(action, approved, old_selection)
            self._check_dependencies(selection, approved)
            source = _safe_artifact_path(self.artifact_root, approved.source_key)
        self._advance(operation, "staging")
        if registration is not None:
            verified = _verify_wheel(source, registration)
            relative_wheel = self._stage_wheel(operation_id, registration, source)
            wheel_path = self.state_root.joinpath(*_safe_relpath(relative_wheel).parts)
            relative_slot = self.environment_installer.install(registration, wheel_path, operation_id)
            slot_rel = _safe_relpath(relative_slot).as_posix()
            expected_slot_rel = (Path("venv-slots") / plugin_id /
                                 f"{approved.version}-{approved.artifact_id}").as_posix()
            slot_path = self.state_root.joinpath(*_safe_relpath(expected_slot_rel).parts)
            if (slot_rel != expected_slot_rel or slot_path.is_symlink()
                    or not self.environment_installer.verify_slot(registration, slot_path)):
                raise ArtifactLifecycleError("environment_slot_verification_failed")
            desired = dict(selection)
            desired_plugins = dict(selection["plugins"])
            desired_plugins[plugin_id] = {
                "artifact_id": registration.approved.artifact_id,
                "version": registration.approved.version,
                "sha256": verified["sha256"],
                "relative_slot": slot_rel,
            }
            desired["plugins"] = desired_plugins
            result_artifact = registration.approved.artifact_id
        self._advance(operation, "staged", result_artifact=result_artifact)
        self._advance(operation, "promoting", result_artifact=result_artifact)
        transaction = {
            "schema": 1,
            "operation_id": operation_id,
            "plugin_id": plugin_id,
            "previous_selection_sha256": _json_sha(selection),
            "new_selection_sha256": _json_sha(desired),
            "previous_selection": selection,
            "new_selection": desired,
            "result_artifact_id": result_artifact,
        }
        txn_dir = self.state_root / "operations" / _safe_operation_id(operation_id)
        txn_dir.mkdir(parents=True, exist_ok=True)
        _assert_no_symlink_path(self.state_root, txn_dir)
        txn_path = txn_dir / "transaction.json"
        if txn_path.exists():
            existing = _read_json_object(txn_path)
            if existing != transaction:
                raise ArtifactLifecycleError("operation_transaction_conflict")
        else:
            _atomic_write(txn_path, _json_bytes(transaction))
        # This atomic pointer update is the promotion boundary. It does not
        # install into Python or claim that a running application has loaded it.
        _atomic_write(self.selection_path, _json_bytes(desired))
        self._advance(operation, "promoted", result_artifact=result_artifact)
        composing = self._advance(operation, "composing", result_artifact=result_artifact)
        return {
            "operation_id": operation_id,
            "state": "composing",
            "plugin_id": plugin_id,
            "selected_artifact_id": result_artifact,
            "operation_revision": _field(composing, "revision"),
            "selection_sha256": _json_sha(desired),
            "composition_pending": True,
        }

    @_operation_locked
    def confirm_composition(self, operation_id: str, *, applied_artifact_id: str | None,
                            expected_operation_revision: int,
                            expected_selection_sha256: str) -> dict[str, Any]:
        """Host-only acknowledgment after a fresh, trusted composition succeeds.

        This method must never be exposed as a direct HTTP operation. The host
        supplies the artifact actually observed in the composed app.
        """
        with _plugin_lock(self.state_root, "selection"):
            operation = self.operation_store.get(operation_id)
            if operation is None or _field(operation, "state") != "composing":
                raise ArtifactLifecycleError("operation_not_awaiting_composition")
            if (type(expected_operation_revision) is not int
                    or _field(operation, "revision") != expected_operation_revision
                    or not _SHA256.fullmatch(expected_selection_sha256)):
                raise ArtifactLifecycleError("composition_confirmation_stale")
            command = getattr(operation, "command", operation)
            plugin_id = _field(command, "plugin_id")
            action = _field(command, "action")
            target = _field(command, "target_artifact_id")
            expected_applied = None if action == "remove" else target
            if applied_artifact_id != expected_applied:
                raise ArtifactLifecycleError("composition_artifact_mismatch")
            selection = self.validated_selection()
            if _json_sha(selection) != expected_selection_sha256:
                raise ArtifactLifecycleError("selection_changed_before_confirmation")
            current = selection["plugins"].get(plugin_id)
            if expected_applied is None:
                if current is not None:
                    raise ArtifactLifecycleError("selection_changed_before_confirmation")
            elif not current or current.get("artifact_id") != expected_applied:
                raise ArtifactLifecycleError("selection_changed_before_confirmation")
            applied = self.validated_selection(applied=True)
            applied_plugins = dict(applied["plugins"])
            if expected_applied is None:
                applied_plugins.pop(plugin_id, None)
            else:
                applied_plugins[plugin_id] = current
            applied["plugins"] = applied_plugins
            _atomic_write(self.applied_path, _json_bytes(applied))
            new = self.operation_store.transition(
                operation_id, expected_state="composing",
                expected_revision=_field(operation, "revision"),
                new_state="succeeded", result_artifact_id=expected_applied)
            return {"operation_id": operation_id, "state": _field(new, "state"),
                    "applied_artifact_id": expected_applied}

    @_operation_locked
    def fail_composition(self, operation_id: str, *, expected_operation_revision: int,
                         expected_selection_sha256: str,
                         error_code: str = "composition_failed") -> dict[str, Any]:
        """Restore the previous selection iff this operation still owns it."""
        if error_code not in {"composition_failed", "concurrent_change"}:
            raise ArtifactLifecycleError("invalid_error_code")
        with _plugin_lock(self.state_root, "selection"):
            operation = self.operation_store.get(operation_id)
            if operation is None or _field(operation, "state") != "composing":
                raise ArtifactLifecycleError("operation_not_awaiting_composition")
            if (type(expected_operation_revision) is not int
                    or _field(operation, "revision") != expected_operation_revision
                    or not _SHA256.fullmatch(expected_selection_sha256)):
                raise ArtifactLifecycleError("composition_confirmation_stale")
            txn_path = self.state_root / "operations" / _safe_operation_id(operation_id) / "transaction.json"
            txn = _read_json_object(txn_path)
            current = self.validated_selection()
            previous = txn.get("previous_selection")
            if not isinstance(previous, dict) or _json_sha(previous) != txn.get("previous_selection_sha256"):
                raise ArtifactLifecycleError("operation_transaction_invalid")
            current_digest = _json_sha(current)
            if expected_selection_sha256 != txn.get("new_selection_sha256"):
                raise ArtifactLifecycleError("selection_changed_before_confirmation")
            if current_digest == txn.get("new_selection_sha256"):
                _atomic_write(self.selection_path, _json_bytes(previous))
            elif current_digest != txn.get("previous_selection_sha256"):
                self._advance_from_record(operation, "recovery_required", error_code="concurrent_change")
                return {"operation_id": operation_id, "state": "recovery_required"}
            failed = self.operation_store.transition(
                operation_id, expected_state="composing",
                expected_revision=_field(operation, "revision"), new_state="failed",
                error_code=error_code)
            return {"operation_id": operation_id, "state": _field(failed, "state"),
                    "selection_restored": True, "data_rollback": False}

    def inspect_recovery(self, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
        """Return sanitized recoverable operation metadata; performs no writes."""
        rows = self.operation_store.recoverable(limit=limit)
        result = []
        for row in rows:
            result.append({
                "operation_id": _field(row, "operation_id"),
                "plugin_id": _field(getattr(row, "command", row), "plugin_id"),
                "action": _field(getattr(row, "command", row), "action"),
                "state": _field(row, "state"),
                "revision": _field(row, "revision"),
                "recovery_available": self._transaction_exists(_field(row, "operation_id")),
            })
        return tuple(result)

    @_operation_locked
    def recover_interrupted(self, operation_id: str, *, worker_id: str) -> dict[str, Any]:
        """Resume only when journal snapshots make the next action unambiguous.

        The Forge store owns the CAS claim. Ambiguous selection state is left
        pending for an operator; this method does not guess which version won.
        """
        # Hold the cross-process selection lock before changing journal state;
        # an executing worker holds this same lock for its whole transaction.
        with _plugin_lock(self.state_root, "selection"):
            operation = self.operation_store.get(operation_id)
            if operation is None:
                raise ArtifactLifecycleError("operation_not_found")
            previous_state = _field(operation, "state")
            if previous_state not in {"claimed", "staging", "staged", "promoting", "promoted", "composing", "recovery_required"}:
                raise ArtifactLifecycleError("operation_not_recoverable")
            if previous_state == "composing":
                # The host must either confirm the fresh composition or explicitly
                # call fail_composition(); repeating promotion here is unsafe.
                return {"operation_id": operation_id, "state": "composing",
                        "recovery_action": "host_composition_confirmation_required"}
            if previous_state in {"claimed", "staging", "staged", "promoting", "promoted"}:
                operation = self.operation_store.transition(
                    operation_id, expected_state=previous_state,
                    expected_revision=_field(operation, "revision"),
                    new_state="recovery_required", error_code="interrupted")
            claim = getattr(self.operation_store, "claim_recovery", None)
            if not callable(claim):
                raise ArtifactLifecycleError("store_does_not_support_recovery_claim")
            recovered = claim(operation_id, worker_id=worker_id,
                              expected_revision=_field(operation, "revision"))
            command = recovered
            plugin_id = _field(command, "plugin_id")
            txn_path = self.state_root / "operations" / _safe_operation_id(operation_id) / "transaction.json"
            if not txn_path.is_file():
                self._discard_operation_temp(recovered)
                return self._execute_claimed(recovered, recovered)
            txn = _read_json_object(txn_path)
            if txn.get("operation_id") != operation_id or txn.get("plugin_id") != plugin_id:
                return self._fail(recovered, "operation_transaction_invalid")
            current = self.validated_selection()
            current_digest = _json_sha(current)
            if current_digest == txn.get("previous_selection_sha256"):
                # An interrupted operation had not crossed its pointer swap;
                # remove only its private temporary directory, never a staged
                # immutable version, then safely replay with the same request.
                registration = self.catalog.get(_field(command, "target_artifact_id"))
                if registration is not None:
                    self._discard_operation_temp(recovered)
                return self._execute_claimed(recovered, recovered)
            if current_digest == txn.get("new_selection_sha256"):
                target_id = txn.get("result_artifact_id")
                if target_id is not None:
                    registration = self.catalog.get(target_id)
                    selected = current["plugins"].get(plugin_id)
                    if (registration is None or not selected
                            or selected.get("artifact_id") != target_id
                            or not self._staged_artifact_valid(registration, selected)):
                        return self._advance_from_record(recovered, "recovery_required",
                                                         error_code="artifact_invalid") and {
                            "operation_id": operation_id, "state": "recovery_required"}
                for state in ("staging", "staged", "promoting", "promoted", "composing"):
                    recovered = self._advance(recovered, state,
                                              result_artifact=txn.get("result_artifact_id"))
                return {"operation_id": operation_id, "state": "composing",
                        "selected_artifact_id": txn.get("result_artifact_id"),
                        "operation_revision": _field(recovered, "revision"),
                        "selection_sha256": current_digest,
                        "composition_pending": True, "recovered": True}
            self._advance_from_record(recovered, "recovery_required",
                                      error_code="concurrent_change")
            return {
                "operation_id": operation_id, "state": "recovery_required"}

    def _stage_wheel(self, operation_id: str, registration: ArtifactApproval, source: Path) -> str:
        approved = registration.approved
        target = (self.state_root / "artifacts" / approved.plugin_id /
                  f"{approved.version}-{approved.artifact_id}")
        target.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_symlink_path(self.state_root, target.parent)
        wheel_name = Path(approved.source_key).name
        wheel_rel = target / wheel_name
        if target.is_symlink() or wheel_rel.is_symlink():
            raise ArtifactLifecycleError("staged_artifact_symlink")
        if target.exists():
            if wheel_rel.is_file() and hashlib.sha256(wheel_rel.read_bytes()).hexdigest() == _expected_hash(approved):
                return wheel_rel.relative_to(self.state_root).as_posix()
            raise ArtifactLifecycleError("staged_artifact_collision")
        temp = target.parent / f".{target.name}.{_safe_operation_id(operation_id)}.staging"
        if temp.exists():
            raise ArtifactLifecycleError("staging_recovery_required")
        temp.mkdir()
        try:
            destination = temp / wheel_name
            with source.open("rb") as reader, destination.open("xb") as writer:
                shutil.copyfileobj(reader, writer, length=1024 * 1024)
                writer.flush()
                os.fsync(writer.fileno())
            if hashlib.sha256(destination.read_bytes()).hexdigest() != _expected_hash(approved):
                raise ArtifactLifecycleError("staged_artifact_hash_mismatch")
            os.replace(temp, target)
        except Exception:
            shutil.rmtree(temp, ignore_errors=True)
            raise
        return wheel_rel.relative_to(self.state_root).as_posix()

    def _staged_artifact_valid(self, registration: ArtifactApproval, selected: dict[str, Any]) -> bool:
        try:
            rel = _safe_relpath(selected["relative_slot"])
            path = self.state_root.joinpath(*rel.parts).resolve(strict=True)
            if not path.is_relative_to(self.state_root) or not path.is_file():
                return False
            return self.environment_installer.verify_slot(registration, path)
        except (OSError, ArtifactLifecycleError, KeyError, TypeError):
            return False

    def _discard_operation_temp(self, operation: Any) -> None:
        command = getattr(operation, "command", operation)
        artifact_id = _field(command, "target_artifact_id")
        registration = self.catalog.get(artifact_id) if artifact_id is not None else None
        if registration is None:
            return
        approved = registration.approved
        target = self.state_root / "artifacts" / approved.plugin_id / f"{approved.version}-{approved.artifact_id}"
        temp = target.parent / f".{target.name}.{_safe_operation_id(_field(operation, 'operation_id'))}.staging"
        if temp.exists():
            if temp.is_symlink() or not temp.is_dir() or not temp.resolve().is_relative_to(self.state_root):
                raise ArtifactLifecycleError("staging_path_invalid")
            shutil.rmtree(temp)

    def _check_operation_lineage(self, action: str, approved: Any, current: dict[str, Any] | None) -> None:
        if action == "install":
            if approved.predecessor_artifact_id is not None:
                raise ArtifactLifecycleError("install_artifact_has_predecessor")
            return
        current_id = current.get("artifact_id") if current else None
        if action == "update":
            if approved.predecessor_artifact_id != current_id:
                raise ArtifactLifecycleError("update_predecessor_mismatch")
        elif action == "rollback":
            current_approval = self.catalog.get(current_id)
            if (current_approval is None
                    or current_approval.approved.predecessor_artifact_id != approved.artifact_id):
                raise ArtifactLifecycleError("rollback_target_not_verified_predecessor")

    def _check_dependencies(self, selection: dict[str, Any], approved: Any) -> None:
        active = selection["plugins"]
        for dependency in getattr(approved, "dependencies", ()):
            dependency_plugin = getattr(dependency, "plugin_id", None)
            dependency_version = getattr(dependency, "version", None)
            selected = active.get(dependency_plugin)
            if not selected or selected.get("version") != dependency_version:
                raise ArtifactLifecycleError("plugin_dependency_not_satisfied")

    def _check_no_dependents(self, selection: dict[str, Any], plugin_id: str) -> None:
        for selected in selection["plugins"].values():
            registration = self.catalog.get(selected.get("artifact_id"))
            if registration is None:
                raise ArtifactLifecycleError("selected_artifact_not_approved")
            dependencies = getattr(registration.approved, "dependencies", ())
            if any(getattr(dep, "plugin_id", None) == plugin_id for dep in dependencies):
                raise ArtifactLifecycleError("plugin_has_active_dependents")

    def _advance(self, operation: Any, new_state: str, *, result_artifact: str | None = None) -> Any:
        current = self.operation_store.get(_field(operation, "operation_id")) or operation
        old_state = _field(current, "state")
        if old_state not in _ALLOWED_STATES:
            raise ArtifactLifecycleError("operation_state_not_executable")
        return self.operation_store.transition(
            _field(current, "operation_id"), expected_state=old_state,
            expected_revision=_field(current, "revision"), new_state=new_state)

    def _advance_from_record(self, operation: Any, new_state: str, *, error_code: str) -> Any:
        return self.operation_store.transition(
            _field(operation, "operation_id"), expected_state=_field(operation, "state"),
            expected_revision=_field(operation, "revision"), new_state=new_state,
            error_code=error_code)

    def _fail(self, operation: Any, code: str) -> dict[str, Any]:
        try:
            current = self.operation_store.get(_field(operation, "operation_id")) or operation
            state = _field(current, "state")
            if state in _ALLOWED_STATES:
                next_state = "recovery_required" if state in {"promoting", "promoted", "composing"} else "failed"
                failed = self.operation_store.transition(
                    _field(current, "operation_id"), expected_state=state,
                    expected_revision=_field(current, "revision"),
                    new_state=next_state, error_code=_safe_journal_error(code, state))
                state = _field(failed, "state")
            return {"operation_id": _field(operation, "operation_id"),
                    "state": state, "error_code": code}
        except Exception:
            return {"operation_id": _safe_text(_field(operation, "operation_id")),
                    "state": "recovery_required", "error_code": "operation_transition_failed"}

    def _transaction_exists(self, operation_id: str) -> bool:
        try:
            return (self.state_root / "operations" / _safe_operation_id(operation_id) / "transaction.json").is_file()
        except ArtifactLifecycleError:
            return False


@dataclass
class _PluginFileLock:
    path: Path
    file_descriptor: int
    local_lock: threading.Lock

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            _unlock_file(self.file_descriptor)
        finally:
            try:
                os.close(self.file_descriptor)
            finally:
                self.local_lock.release()


def _plugin_lock(state_root: Path, plugin_id: str) -> _PluginFileLock:
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.setdefault(str(state_root / plugin_id), threading.Lock())
    if not lock.acquire(blocking=False):
        raise ArtifactLifecycleError("plugin_operation_busy")
    path = state_root / ".locks" / f"{plugin_id}.lock"
    fd = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_symlink_path(state_root, path.parent)
        if path.is_symlink():
            raise ArtifactLifecycleError("operation_lock_symlink")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        _lock_file(fd)
        os.lseek(fd, 1, os.SEEK_SET)
        data = json.dumps({"pid": os.getpid(), "plugin_id": plugin_id}, sort_keys=True).encode("utf-8")
        os.write(fd, data)
        os.ftruncate(fd, 1 + len(data))
        os.fsync(fd)
        return _PluginFileLock(path, fd, lock)
    except (BlockingIOError, FileExistsError) as exc:
        if fd is not None:
            os.close(fd)
        lock.release()
        raise ArtifactLifecycleError("plugin_operation_busy") from exc
    except Exception:
        if fd is not None:
            try:
                _unlock_file(fd)
            finally:
                os.close(fd)
        lock.release()
        raise


def _lock_file(fd: int) -> None:
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"\0")
            os.fsync(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_file(fd: int) -> None:
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)


def _field(value: Any, name: str) -> Any:
    if isinstance(value, Mapping):
        if name not in value:
            raise ArtifactLifecycleError("operation_record_invalid")
        return value[name]
    if not hasattr(value, name):
        raise ArtifactLifecycleError("operation_record_invalid")
    return getattr(value, name)


def _assert_journal_approval(operation: Any, approved: Any) -> None:
    """Bind queued metadata to the worker's trusted artifact catalogue."""
    if (_field(operation, "artifact_sha256") != _expected_hash(approved)
            or _field(operation, "artifact_version") != approved.version):
        raise ArtifactLifecycleError("journal_approval_snapshot_mismatch")
    raw = _field(operation, "artifact_metadata_json")
    try:
        persisted = json.loads(raw)
        approved_value = json.loads(json.dumps(
            asdict(approved), sort_keys=True, separators=(",", ":")))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ArtifactLifecycleError("journal_approval_snapshot_invalid") from exc
    if persisted != approved_value:
        raise ArtifactLifecycleError("journal_approval_snapshot_mismatch")


def _safe_journal_error(code: str, state: str) -> str:
    allowed = {
        "artifact_invalid", "compatibility_mismatch", "dependency_missing",
        "dependency_version_mismatch", "promotion_failed", "staging_failed",
        "composition_failed", "interrupted", "concurrent_change", "unknown",
    }
    if code in allowed:
        return code
    if "compatib" in code:
        return "compatibility_mismatch"
    if "depend" in code:
        return "dependency_missing"
    if state in {"promoting", "promoted", "composing"}:
        return "promotion_failed"
    if state in {"claimed", "staging", "staged"}:
        return "staging_failed"
    return "unknown"


def _safe_operation_id(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value):
        raise ArtifactLifecycleError("invalid_operation_id")
    return value


def _safe_text(value: Any) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value) else "unknown"


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _json_sha(value: Any) -> str:
    return hashlib.sha256(_json_bytes(value)).hexdigest()


def _read_json_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactLifecycleError("operation_transaction_invalid") from exc
    if not isinstance(value, dict):
        raise ArtifactLifecycleError("operation_transaction_invalid")
    return value
