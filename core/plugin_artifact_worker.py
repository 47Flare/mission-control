"""Offline laboratory worker for building immutable plugin-version venv slots.

The module is intended to be called by a dedicated local CLI process, never by
the Flask request path. It uses only a host-owned Python, requirements lock,
wheelhouse manifest, approval catalogue, and fixed operation store. No option
from HTTP is accepted and plugin code is never imported by this worker.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from .plugin_artifact_executor import (
    ArtifactApproval,
    ArtifactLifecycleError,
    PluginArtifactExecutor,
    _MAX_ARCHIVE_SIZE,
    _REQ,
    _canonical_name,
    _safe_operation_id,
    _assert_no_symlink_path,
    _verify_wheel,
    _safe_relpath,
)


class OfflineEnvironmentInstaller:
    """Build an isolated venv slot from approved offline wheels only.

    Each plugin version gets a separate venv at a stable path. The path is not
    selected until all installation and post-install checks pass. Existing
    slots are immutable and must validate before reuse. This does not provide
    OS process isolation from a host that chooses to run the plugin.
    """

    def __init__(self, *, python_executable: str | os.PathLike[str],
                 state_root: str | os.PathLike[str],
                 requirements_file: str | os.PathLike[str],
                 requirements_sha256: str,
                 wheelhouse_root: str | os.PathLike[str],
                 wheelhouse_manifest: str | os.PathLike[str],
                 wheelhouse_manifest_sha256: str,
                 expected_python: tuple[int, int] = (3, 12),
                 timeout_seconds: int = 300):
        self.python = Path(python_executable).resolve(strict=True)
        self.state_root = Path(state_root).resolve(strict=True)
        self.requirements_file = Path(requirements_file).resolve(strict=True)
        self.wheelhouse_root = Path(wheelhouse_root).resolve(strict=True)
        self.wheelhouse_manifest = Path(wheelhouse_manifest).resolve(strict=True)
        self.requirements_sha256 = _sha_arg(requirements_sha256)
        self.wheelhouse_manifest_sha256 = _sha_arg(wheelhouse_manifest_sha256)
        if not self.python.is_file() or not self.state_root.is_dir() or not self.wheelhouse_root.is_dir():
            raise ArtifactLifecycleError("installer_path_invalid")
        if not self.requirements_file.is_file() or not self.wheelhouse_manifest.is_file():
            raise ArtifactLifecycleError("installer_lock_or_manifest_missing")
        if not isinstance(expected_python, tuple) or len(expected_python) != 2:
            raise ArtifactLifecycleError("invalid_python_version_policy")
        if (type(timeout_seconds) is not int or timeout_seconds < 10 or timeout_seconds > 1800):
            raise ArtifactLifecycleError("invalid_worker_timeout")
        self.expected_python = expected_python
        self.timeout_seconds = timeout_seconds
        self.slots_root = self.state_root / "venv-slots"
        self.slots_root.mkdir(parents=True, exist_ok=True)
        self._lock_pins = self._read_lock()
        self._wheelhouse = self._verify_wheelhouse()
        self._verify_runtime_version()

    def install(self, registration: ArtifactApproval, staged_wheel: Path,
                operation_id: str) -> str:
        """Install an already staged, verified wheel into its version slot."""
        operation_id = _safe_operation_id(operation_id)
        approved = registration.approved
        if not staged_wheel.is_file() or staged_wheel.is_symlink():
            raise ArtifactLifecycleError("staged_wheel_missing")
        verified = _verify_wheel(staged_wheel, registration)
        for requirement in registration.python_requirements:
            match = _REQ.fullmatch(requirement)
            if not match or f"{_canonical_name(match.group(1))}=={match.group(2)}" not in self._lock_pins:
                raise ArtifactLifecycleError("plugin_dependency_outside_core_lock")

        slot = self.slots_root / approved.plugin_id / f"{approved.version}-{approved.artifact_id}"
        slot.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_symlink_path(self.state_root, slot.parent)
        if slot.exists():
            if slot.is_symlink() or not slot.is_dir() or not self.verify_slot(registration, slot):
                raise ArtifactLifecycleError("existing_environment_slot_invalid")
            return slot.relative_to(self.state_root).as_posix()
        building = slot.parent / f".{slot.name}.{operation_id}.building"
        if building.is_symlink():
            raise ArtifactLifecycleError("environment_build_symlink")
        if building.exists():
            raise ArtifactLifecycleError("environment_build_recovery_required")
        building.mkdir()
        marker = building / ".g62-build-in-progress"
        marker.write_text(operation_id, encoding="ascii")
        temp_dir = self.state_root / "worker-tmp" / operation_id
        temp_dir.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_symlink_path(self.state_root, temp_dir.parent)
        temp_dir.mkdir(parents=True, exist_ok=False)
        try:
            self._run((str(self.python), "-m", "venv", str(building)), cwd=temp_dir)
            venv_python = _venv_python(building)
            if not venv_python.is_file():
                raise ArtifactLifecycleError("venv_python_missing")
            self._install_core_lock(venv_python, temp_dir)
            self._run((str(venv_python), "-m", "pip", "--isolated", "install",
                       "--no-index", "--no-deps", "--no-cache-dir",
                       "--disable-pip-version-check", "--no-warn-script-location",
                       str(staged_wheel)), cwd=temp_dir)
            self._run((str(venv_python), "-m", "pip", "--isolated", "check"), cwd=temp_dir)
            purelib = self._purelib(venv_python, temp_dir)
            self._verify_installed_distribution(purelib, registration, staged_wheel)
            marker.unlink()
            ready = {
                "schema": 1,
                "artifact_id": approved.artifact_id,
                "plugin_id": approved.plugin_id,
                "version": approved.version,
                "wheel_sha256": verified["sha256"],
                "requirements_sha256": self.requirements_sha256,
                "wheelhouse_manifest_sha256": self.wheelhouse_manifest_sha256,
                "core_api": "1.1.0",
                "python": list(self.expected_python),
            }
            (building / "G62-READY.json").write_text(
                json.dumps(ready, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
            # Do not rename the venv: scripts and launchers can embed its path.
            os.replace(building, slot)
            return slot.relative_to(self.state_root).as_posix()
        except ArtifactLifecycleError:
            raise
        except subprocess.TimeoutExpired as exc:
            raise ArtifactLifecycleError("offline_install_timeout") from exc
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            raise ArtifactLifecycleError("offline_install_failed") from exc
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def verify_slot(self, registration: ArtifactApproval, slot: Path) -> bool:
        try:
            approved = registration.approved
            resolved = slot.resolve(strict=True)
            if not resolved.is_relative_to(self.slots_root.resolve(strict=True)):
                return False
            ready = json.loads((resolved / "G62-READY.json").read_text(encoding="utf-8"))
            if (ready.get("schema") != 1 or ready.get("artifact_id") != approved.artifact_id
                    or ready.get("plugin_id") != approved.plugin_id
                    or ready.get("version") != approved.version
                    or ready.get("wheel_sha256") != approved.sha256
                    or ready.get("requirements_sha256") != self.requirements_sha256
                    or ready.get("wheelhouse_manifest_sha256") != self.wheelhouse_manifest_sha256
                    or ready.get("core_api") != "1.1.0"
                    or ready.get("python") != list(self.expected_python)):
                return False
            venv_python = _venv_python(resolved)
            purelib = self._purelib(venv_python, resolved)
            wheel = self._find_approved_staged_wheel(registration)
            self._verify_installed_distribution(purelib, registration, wheel)
            return True
        except (OSError, ValueError, TypeError, KeyError, ArtifactLifecycleError,
                subprocess.SubprocessError, json.JSONDecodeError):
            return False

    def _read_lock(self) -> frozenset[str]:
        raw = self.requirements_file.read_bytes()
        if hashlib.sha256(raw).hexdigest() != self.requirements_sha256:
            raise ArtifactLifecycleError("core_requirements_lock_hash_mismatch")
        if len(raw) > 1024 * 1024:
            raise ArtifactLifecycleError("core_requirements_lock_too_large")
        pins: set[str] = set()
        try:
            lines = raw.decode("utf-8").splitlines()
        except UnicodeDecodeError as exc:
            raise ArtifactLifecycleError("core_requirements_lock_invalid") from exc
        for line in lines:
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            fields = value.split()
            if (len(fields) < 2 or " ".join(fields) != value
                    or any(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", field) is None
                           for field in fields[1:])
                    or len(set(fields[1:])) != len(fields[1:])):
                raise ArtifactLifecycleError("core_requirements_not_exact_pins")
            match = _REQ.fullmatch(fields[0])
            if match is None:
                raise ArtifactLifecycleError("core_requirements_not_exact_pins")
            pin = f"{_canonical_name(match.group(1))}=={match.group(2)}"
            if pin in pins:
                raise ArtifactLifecycleError("duplicate_core_requirement")
            pins.add(pin)
        return frozenset(pins)

    def _verify_wheelhouse(self) -> frozenset[str]:
        raw = self.wheelhouse_manifest.read_bytes()
        if hashlib.sha256(raw).hexdigest() != self.wheelhouse_manifest_sha256:
            raise ArtifactLifecycleError("wheelhouse_manifest_hash_mismatch")
        try:
            manifest = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ArtifactLifecycleError("wheelhouse_manifest_invalid") from exc
        files = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(files, dict):
            raise ArtifactLifecycleError("wheelhouse_manifest_invalid")
        actual = {path.name: path for path in self.wheelhouse_root.glob("*.whl")}
        if set(actual) != set(files):
            raise ArtifactLifecycleError("wheelhouse_contents_mismatch")
        children = tuple(self.wheelhouse_root.iterdir())
        if any(child.is_symlink() or not child.is_file() or child.suffix.lower() != ".whl"
               for child in children):
            raise ArtifactLifecycleError("wheelhouse_contains_unapproved_file")
        for name, digest in files.items():
            if (not isinstance(name, str) or Path(name).name != name
                    or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise ArtifactLifecycleError("wheelhouse_manifest_invalid")
            path = actual[name]
            if path.is_symlink() or path.stat().st_size > _MAX_ARCHIVE_SIZE:
                raise ArtifactLifecycleError("wheelhouse_member_invalid")
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ArtifactLifecycleError("wheelhouse_hash_mismatch")
            _verify_support_wheel(path)
        return frozenset(files)

    def _verify_runtime_version(self) -> None:
        result = self._run((str(self.python), "-c",
                            "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"),
                           cwd=self.state_root)
        try:
            actual = tuple(int(x) for x in result.stdout.strip().split("."))
        except (ValueError, AttributeError) as exc:
            raise ArtifactLifecycleError("python_version_unreadable") from exc
        if actual != self.expected_python:
            raise ArtifactLifecycleError("python_version_incompatible")

    def _install_core_lock(self, venv_python: Path, cwd: Path) -> None:
        self._run((str(venv_python), "-m", "pip", "--isolated", "install",
                   "--no-index", "--find-links", str(self.wheelhouse_root),
                   "--require-hashes", "--no-cache-dir", "--disable-pip-version-check",
                   "--no-warn-script-location", "-r", str(self.requirements_file)), cwd=cwd)

    def _purelib(self, venv_python: Path, cwd: Path) -> Path:
        result = self._run((str(venv_python), "-c",
                            "import json,sysconfig; print(json.dumps(sysconfig.get_paths()['purelib']))"), cwd=cwd)
        try:
            path = Path(json.loads(result.stdout.strip())).resolve(strict=True)
        except (OSError, ValueError, json.JSONDecodeError, AttributeError) as exc:
            raise ArtifactLifecycleError("venv_purelib_unavailable") from exc
        if not path.is_dir():
            raise ArtifactLifecycleError("venv_purelib_unavailable")
        return path

    def _verify_installed_distribution(self, purelib: Path,
                                      registration: ArtifactApproval,
                                      staged_wheel: Path) -> None:
        expected = _wheel_payload(staged_wheel, registration)
        dist_name = _canonical_name(registration.distribution_name).replace("-", "_")
        version = registration.approved.version
        candidates = [p for p in purelib.glob("*.dist-info")
                      if p.name.lower().startswith(f"{dist_name}-{version}".lower())]
        if len(candidates) != 1:
            raise ArtifactLifecycleError("installed_distribution_metadata_ambiguous")
        dist_info = candidates[0]
        record = dist_info / "RECORD"
        if not record.is_file() or record.is_symlink():
            raise ArtifactLifecycleError("installed_record_missing")
        record_map = _verify_record_tree(purelib, dist_info, record)
        module_root = registration.approved.module_name.split(".", 1)[0]
        module_path = purelib / module_root
        expected_package = {name for name in expected
                            if PurePosixPath(name).parts[0] == module_root
                            or name == module_root + ".py"}
        if module_path.is_dir():
            actual_package = set()
            for item in module_path.rglob("*"):
                if item.is_symlink():
                    raise ArtifactLifecycleError("installed_plugin_symlink")
                if not item.is_file():
                    continue
                relative = item.relative_to(purelib).as_posix()
                parts = PurePosixPath(relative).parts
                if len(parts) >= 3 and parts[-2] == "__pycache__" and parts[-1].endswith(".pyc"):
                    # pip may compile source to a normal cache during install;
                    # the G44 verified importer compiles RECORD-verified .py
                    # bytes and never executes this cache.
                    continue
                actual_package.add(relative)
        else:
            actual_package = {module_root + ".py"} if module_path.with_suffix(".py").is_file() else set()
        if actual_package != expected_package:
            raise ArtifactLifecycleError("installed_plugin_file_set_mismatch")
        for name, digest in expected.items():
            path = purelib.joinpath(*Path(name).parts)
            if not path.is_file() or path.is_symlink():
                raise ArtifactLifecycleError("installed_plugin_file_missing")
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ArtifactLifecycleError("installed_plugin_file_mismatch")
        manifest_path = purelib.joinpath(*Path(registration.manifest_path).parts)
        if not manifest_path.is_file() or not record_map.get(registration.manifest_path):
            raise ArtifactLifecycleError("installed_manifest_not_recorded")
        for path in purelib.rglob("*.pth"):
            if path.is_relative_to(dist_info) or path.is_relative_to(purelib / registration.approved.module_name.split(".", 1)[0]):
                raise ArtifactLifecycleError("installed_plugin_pth_rejected")

    def _find_approved_staged_wheel(self, registration: ArtifactApproval) -> Path:
        candidates = tuple((self.state_root / "artifacts" / registration.approved.plugin_id /
                            f"{registration.approved.version}-{registration.approved.artifact_id}").glob("*.whl"))
        if len(candidates) != 1:
            raise ArtifactLifecycleError("staged_wheel_missing_or_ambiguous")
        return candidates[0]

    def _run(self, argv: tuple[str, ...], *, cwd: Path) -> subprocess.CompletedProcess[str]:
        # All executable/paths are host-owned fields. No shell or request args.
        env = _sanitized_environment(self.state_root / "worker-tmp")
        try:
            result = subprocess.run(
                argv, cwd=str(cwd), env=env, shell=False, check=False,
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise ArtifactLifecycleError("offline_worker_timeout") from exc
        if result.returncode != 0:
            # Deliberately do not expose pip's arbitrary output in the journal/UI.
            raise ArtifactLifecycleError("offline_worker_command_failed")
        return result


def main() -> int:
    """Process one queued operation from a host-owned synthetic lab config.

    The worker accepts no command line options. An administrator launches it
    locally with `FLAREBO_LAB=1` and an absolute config path in
    `FLAREBO_G62_WORKER_CONFIG`. HTTP requests cannot set these process values.
    """
    if os.environ.get("FLAREBO_LAB") != "1":
        print('{"status":"blocked","error_code":"laboratory_opt_in_required"}')
        return 2
    config_raw = os.environ.get("FLAREBO_G62_WORKER_CONFIG", "")
    if not config_raw:
        print('{"status":"blocked","error_code":"worker_config_required"}')
        return 2
    try:
        executor = open_executor_from_worker_config(config_raw)
        config = json.loads(Path(config_raw).read_text(encoding="utf-8"))
        worker_id = config.get("worker_id")
        recover_id = os.environ.get("FLAREBO_G62_RECOVER_OPERATION_ID")
        if recover_id:
            result = executor.recover_interrupted(recover_id, worker_id=worker_id)
        else:
            result = executor.execute_next(worker_id=worker_id)
        print(json.dumps({"status": "idle"} if result is None else result,
                         sort_keys=True, separators=(",", ":")))
        return 0
    except ArtifactLifecycleError as exc:
        print(json.dumps({"status": "blocked", "error_code": exc.code},
                         sort_keys=True, separators=(",", ":")))
        return 2
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError,
            TypeError, ValueError, subprocess.SubprocessError):
        print('{"status":"blocked","error_code":"worker_start_failed"}')
        return 2


def open_executor_from_worker_config(config_path: str | os.PathLike[str]) -> PluginArtifactExecutor:
    """Open the host-owned lifecycle runtime for a laboratory worker/composer.

    This validates static paths/catalogue and opens the already-created journal;
    it neither claims nor processes operations. Keep it out of HTTP request paths.
    """
    if os.environ.get("FLAREBO_LAB") != "1":
        raise ArtifactLifecycleError("laboratory_opt_in_required")
    config_input = Path(config_path)
    if not config_input.is_absolute() or config_input.is_symlink():
        raise ArtifactLifecycleError("worker_config_path_invalid")
    config_file = config_input.resolve(strict=True)
    config = json.loads(config_file.read_text(encoding="utf-8"))
    required = {
        "schema", "lab_root", "artifact_root", "state_root", "wheelhouse_root",
        "wheelhouse_manifest", "wheelhouse_manifest_sha256", "journal_path",
        "python_executable", "requirements_file", "requirements_sha256",
        "approved_artifacts", "worker_id",
    }
    allowed = required | {"expected_python", "timeout_seconds"}
    if (not isinstance(config, dict) or config.get("schema") != 1
            or not required.issubset(config) or set(config) - allowed):
        raise ArtifactLifecycleError("worker_config_invalid")
    lab_root = Path(config["lab_root"]).resolve(strict=True)
    if not config_file.is_relative_to(lab_root):
        raise ArtifactLifecycleError("worker_config_outside_lab_root")
    artifact_root = _lab_path(lab_root, config["artifact_root"], must_exist=True)
    state_root = _lab_path(lab_root, config["state_root"], must_exist=True)
    wheelhouse_root = _lab_path(lab_root, config["wheelhouse_root"], must_exist=True)
    wheelhouse_manifest = _lab_path(lab_root, config["wheelhouse_manifest"], must_exist=True)
    journal = _lab_path(lab_root, config["journal_path"], must_exist=True)
    if not journal.is_file() or not journal.is_relative_to(state_root):
        raise ArtifactLifecycleError("journal_path_outside_state_root")
    python = Path(config["python_executable"]).resolve(strict=True)
    requirements_file = Path(config["requirements_file"]).resolve(strict=True)
    if not python.is_file() or not requirements_file.is_file():
        raise ArtifactLifecycleError("python_or_lock_missing")

    # Delayed import keeps normal Core/web imports free of lifecycle DB setup.
    from .plugin_lifecycle import (ApprovedArtifact, PluginDependency,
                                  SQLitePluginLifecycleStore,
                                  validate_approved_catalog)
    approvals = {}
    artifacts = []
    raw_artifacts = config.get("approved_artifacts")
    if not isinstance(raw_artifacts, list):
        raise ArtifactLifecycleError("approved_catalog_invalid")
    for item in raw_artifacts:
        if not isinstance(item, dict) or set(item) != {"approved", "python_requirements"}:
            raise ArtifactLifecycleError("approved_catalog_invalid")
        raw = item["approved"]
        if not isinstance(raw, dict):
            raise ArtifactLifecycleError("approved_artifact_invalid")
        values = dict(raw)
        values["dependencies"] = tuple(PluginDependency(**dep) for dep in values.get("dependencies", ()))
        approved = ApprovedArtifact(**values)
        artifacts.append(approved)
        approvals[approved.artifact_id] = ArtifactApproval(
            approved=approved,
            python_requirements=tuple(item["python_requirements"]),
        )
    validate_approved_catalog(tuple(artifacts))
    store = SQLitePluginLifecycleStore(journal)
    installer = OfflineEnvironmentInstaller(
        python_executable=python,
        state_root=state_root,
        requirements_file=requirements_file,
        requirements_sha256=config["requirements_sha256"],
        wheelhouse_root=wheelhouse_root,
        wheelhouse_manifest=wheelhouse_manifest,
        wheelhouse_manifest_sha256=config["wheelhouse_manifest_sha256"],
        expected_python=tuple(config.get("expected_python", (3, 12))),
        timeout_seconds=config.get("timeout_seconds", 300),
    )
    return PluginArtifactExecutor(
        catalog=approvals,
        artifact_root=artifact_root,
        state_root=state_root,
        operation_store=store,
        environment_installer=installer,
        operation_lock_root=lab_root,
    )


def _lab_path(root: Path, value: Any, *, must_exist: bool) -> Path:
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ArtifactLifecycleError("lab_paths_must_be_absolute")
    path = Path(value)
    if path.is_symlink():
        raise ArtifactLifecycleError("lab_path_symlink")
    resolved = path.resolve(strict=must_exist)
    if not resolved.is_relative_to(root):
        raise ArtifactLifecycleError("lab_path_outside_root")
    return resolved


def _venv_python(root: Path) -> Path:
    candidates = (root / "Scripts" / "python.exe", root / "bin" / "python")
    return next((path for path in candidates if path.is_file()), candidates[0])


def _verify_support_wheel(path: Path) -> None:
    """Validate an approved Core-lock wheel before pip can place it on sys.path."""
    try:
        with zipfile.ZipFile(path, "r") as wheel:
            infos = wheel.infolist()
            if not infos or len(infos) > 4096:
                raise ArtifactLifecycleError("wheelhouse_wheel_member_count_invalid")
            contents: dict[str, bytes] = {}
            folded: set[str] = set()
            total = 0
            for info in infos:
                rel = _safe_relpath(info.filename.rstrip("/"))
                name = rel.as_posix()
                if info.is_dir():
                    continue
                if name in contents or name.casefold() in folded:
                    raise ArtifactLifecycleError("wheelhouse_wheel_duplicate_member")
                folded.add(name.casefold())
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode) or info.flag_bits & 0x1:
                    raise ArtifactLifecycleError("wheelhouse_wheel_member_invalid")
                if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                    raise ArtifactLifecycleError("wheelhouse_wheel_compression_invalid")
                if name.lower().endswith((".pth", ".pyc")):
                    raise ArtifactLifecycleError("wheelhouse_wheel_executable_startup_file")
                total += info.file_size
                if total > 64 * 1024 * 1024:
                    raise ArtifactLifecycleError("wheelhouse_wheel_size_limit")
                if (info.file_size > 1024 * 1024 and info.compress_size > 0
                        and info.file_size / info.compress_size > 200):
                    raise ArtifactLifecycleError("wheelhouse_wheel_compression_ratio_limit")
                contents[name] = wheel.read(info)
    except ArtifactLifecycleError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ArtifactLifecycleError("wheelhouse_wheel_invalid") from exc

    record_files = [name for name in contents if name.endswith(".dist-info/RECORD")]
    if len(record_files) != 1:
        raise ArtifactLifecycleError("wheelhouse_wheel_record_missing")
    record_name = record_files[0]
    rows: dict[str, tuple[str, str]] = {}
    try:
        for row in csv.reader(io.StringIO(contents[record_name].decode("utf-8"), newline="")):
            if len(row) != 3:
                raise ArtifactLifecycleError("wheelhouse_wheel_record_invalid")
            name = _safe_relpath(row[0]).as_posix()
            if name in rows:
                raise ArtifactLifecycleError("wheelhouse_wheel_record_duplicate")
            rows[name] = (row[1], row[2])
    except (UnicodeDecodeError, csv.Error) as exc:
        raise ArtifactLifecycleError("wheelhouse_wheel_record_invalid") from exc
    if set(rows) != set(contents):
        raise ArtifactLifecycleError("wheelhouse_wheel_record_file_set_mismatch")
    for name, data in contents.items():
        digest_spec, size_spec = rows[name]
        if name == record_name and not digest_spec and not size_spec:
            continue
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        if digest_spec != f"sha256={digest}" or size_spec != str(len(data)):
            raise ArtifactLifecycleError("wheelhouse_wheel_record_mismatch")


def _sha_arg(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ArtifactLifecycleError("invalid_sha256_argument")
    return value


def _sanitized_environment(temp_root: Path) -> dict[str, str]:
    temp_root.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = {}
    for key in ("PATH", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update({
        "TEMP": str(temp_root.resolve()),
        "TMP": str(temp_root.resolve()),
        "TMPDIR": str(temp_root.resolve()),
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_NO_INDEX": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INPUT": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    return env


def _wheel_payload(path: Path, registration: ArtifactApproval) -> dict[str, str]:
    result: dict[str, str] = {}
    import zipfile
    with zipfile.ZipFile(path) as archive:
        module_root = registration.approved.module_name.split(".", 1)[0]
        for name in archive.namelist():
            if name.endswith("/"):
                continue
            first = Path(name).parts[0]
            if (first == module_root or name == module_root + ".py"
                    or (first.endswith(".dist-info") and Path(name).name in
                        {"METADATA", "WHEEL", "entry_points.txt"})):
                result[name] = hashlib.sha256(archive.read(name)).hexdigest()
    return result


def _verify_record_tree(purelib: Path, dist_info: Path, record: Path) -> dict[str, str]:
    import base64
    import csv
    import io
    rows = csv.reader(io.StringIO(record.read_text(encoding="utf-8"), newline=""))
    seen: set[str] = set()
    result: dict[str, str] = {}
    for row in rows:
        if len(row) != 3:
            raise ArtifactLifecycleError("installed_record_invalid")
        relative, hash_spec, size_spec = row
        if "\\" in relative or relative.startswith("/") or ":" in relative:
            raise ArtifactLifecycleError("installed_record_path_invalid")
        path = PurePosixPath(relative)
        if path.is_absolute() or ".." in path.parts:
            raise ArtifactLifecycleError("installed_record_path_invalid")
        normalized = path.as_posix()
        if normalized in seen:
            raise ArtifactLifecycleError("installed_record_duplicate")
        seen.add(normalized)
        target = purelib.joinpath(*path.parts)
        if target.is_symlink() or not target.is_file():
            raise ArtifactLifecycleError("installed_record_file_invalid")
        data = target.read_bytes()
        if not hash_spec and not size_spec and target == record:
            continue
        if not hash_spec and not size_spec:
            parts = path.parts
            if len(parts) >= 3 and parts[-2] == "__pycache__" and parts[-1].endswith(".pyc"):
                result[normalized] = "pip-generated-bytecode-ignored-by-verified-loader"
                continue
            raise ArtifactLifecycleError("installed_record_hash_missing_or_weak")
        if not hash_spec.startswith("sha256=") or size_spec != str(len(data)):
            raise ArtifactLifecycleError("installed_record_hash_missing_or_weak")
        expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        if hash_spec[7:] != expected:
            raise ArtifactLifecycleError("installed_record_hash_mismatch")
        result[normalized] = expected
    dist_prefix = dist_info.relative_to(purelib).as_posix() + "/"
    actual_dist_files = {item.relative_to(purelib).as_posix()
                         for item in dist_info.rglob("*") if item.is_file()}
    recorded_dist_files = {name for name in seen if name.startswith(dist_prefix)}
    if actual_dist_files != recorded_dist_files:
        raise ArtifactLifecycleError("installed_record_file_set_mismatch")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
