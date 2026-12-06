import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy.mcp import host_runtime
from deploy.mcp.host_runtime import OperationError, _manifest_and_files


class HostBundleValidationTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                         "release parent ownership/modes are Linux root-only")
    def test_release_parent_is_traversable_but_not_listable_by_service_user(self):
        with tempfile.TemporaryDirectory() as directory:
            mcp_root = Path(directory) / "mcp"
            releases = mcp_root / "releases"
            mcp_root.mkdir(mode=0o755)
            releases.mkdir(mode=0o700)
            with patch.object(host_runtime, "MCP_ROOT", mcp_root), \
                    patch.object(host_runtime, "RELEASES", releases):
                host_runtime._prepare_release_parent()
                host_runtime._validate_release_parent()
            info = releases.stat(follow_symlinks=False)
            self.assertEqual(info.st_uid, 0)
            self.assertEqual(info.st_gid, 0)
            self.assertEqual(info.st_mode & 0o777, 0o711)
            self.assertTrue(info.st_mode & 0o001)  # flarecore can traverse current target
            self.assertFalse(info.st_mode & 0o004)  # flarecore cannot enumerate releases

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                         "release parent ownership/modes are Linux root-only")
    def test_release_parent_rejects_group_or_other_writable_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            mcp_root = Path(directory) / "mcp"
            releases = mcp_root / "releases"
            mcp_root.mkdir(mode=0o755)
            releases.mkdir(mode=0o777)
            releases.chmod(0o777)
            with patch.object(host_runtime, "MCP_ROOT", mcp_root), \
                    patch.object(host_runtime, "RELEASES", releases):
                with self.assertRaisesRegex(OperationError, "mcp_release_parent_invalid"):
                    host_runtime._prepare_release_parent()
            self.assertEqual(releases.stat().st_mode & 0o777, 0o777)

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                         "release ownership/modes are Linux root-only")
    def test_release_permissions_make_payload_readable_and_only_approved_scripts_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / "release"
            scripts = release / "venv/bin"
            scripts.mkdir(parents=True, mode=0o700)
            (release / "venv/pyvenv.cfg").write_text("home=/usr/bin\n", encoding="ascii")
            (release / "wheelhouse.whl").write_bytes(b"wheel")
            (scripts / "mission-control-mcp").write_text("#!/bin/python\n", encoding="ascii")
            (scripts / "activate").write_text("activate\n", encoding="ascii")
            for path in (release / "venv/pyvenv.cfg", release / "wheelhouse.whl",
                         scripts / "mission-control-mcp", scripts / "activate"):
                path.chmod(0o600)

            host_runtime._normalize_release_permissions(release, {"mission-control-mcp"})

            self.assertEqual((release / "venv/pyvenv.cfg").stat().st_mode & 0o777, 0o644)
            self.assertEqual((release / "wheelhouse.whl").stat().st_mode & 0o777, 0o644)
            self.assertEqual((scripts / "mission-control-mcp").stat().st_mode & 0o777, 0o755)
            self.assertEqual((scripts / "activate").stat().st_mode & 0o777, 0o644)
            self.assertEqual(scripts.stat().st_mode & 0o777, 0o755)

    def test_bootstrapped_bundle_path_is_fixed_and_root_private(self):
        if os.name != "posix" or os.geteuid() != 0:
            self.skipTest("requires Linux root-owned bootstrap artifact")
        with tempfile.TemporaryDirectory() as directory:
            bundle = self.make_bundle(directory)
            os.chmod(bundle, 0o644)
            with patch("deploy.mcp.host_runtime.STAGING", Path(directory) / "other-stage"), \
                    patch("deploy.mcp.host_runtime.BOOTSTRAP_BUNDLE", bundle.resolve()), \
                    self.approved_bundle_context():
                with self.assertRaisesRegex(OperationError, "mcp_bootstrap_bundle_permissions_invalid"):
                    _manifest_and_files(bundle, hashlib.sha256(bundle.read_bytes()).hexdigest())
                os.chmod(bundle, 0o600)
                manifest, files = _manifest_and_files(
                    bundle, hashlib.sha256(bundle.read_bytes()).hexdigest())
            self.assertEqual(manifest["release"], "mcp-1234567")
            self.assertIn("requirements.lock", files)

    def test_uninstalled_systemd_state_is_recognized_from_load_state(self):
        output = "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n"
        with patch("deploy.mcp.host_runtime.subprocess.run") as run:
            run.return_value = type("Completed", (), {"stdout": output, "returncode": 1})()
            self.assertEqual(host_runtime._unit_state(), (False, False))
        self.assertEqual(run.call_count, 1)

    def test_loaded_systemd_state_is_checked_with_systemctl(self):
        outputs = iter((
            "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n",
            "active\n", "enabled\n",
        ))
        with patch("deploy.mcp.host_runtime.subprocess.run") as run:
            run.side_effect = lambda *args, **kwargs: type(
                "Completed", (), {"stdout": next(outputs), "returncode": 0})()
            self.assertEqual(host_runtime._unit_state(), (True, True))
        self.assertEqual(run.call_count, 3)

    def test_locked_cryptography_runtime_dependency_is_in_bundle_lock(self):
        root = Path(__file__).resolve().parents[1]
        lock = (root / "requirements-linux-cp311.lock").read_text(encoding="utf-8")
        self.assertIn("cffi==2.0.0 --hash=sha256:", lock)
        self.assertIn("truststore==0.10.5 --hash=sha256:", lock)

    def test_venv_is_created_at_final_release_path(self):
        final_venv = Path("/opt/mcp/releases/mcp-1234567/venv")
        with patch("deploy.mcp.host_runtime.subprocess.run") as run:
            host_runtime._create_venv(final_venv)
        self.assertEqual(run.call_args.args[0][-1], str(final_venv))
        self.assertIn("--without-pip", run.call_args.args[0])

    def test_bootstrap_pip_uses_only_the_pinned_wheel_via_pythonpath(self):
        python = Path("/opt/mcp/releases/mcp-1234567/venv/bin/python")
        wheel = Path("/tmp/stage/installer-wheelhouse/pip-25.3-py3-none-any.whl")
        lock = Path("/tmp/stage/installer-requirements.lock")
        with patch("deploy.mcp.host_runtime.subprocess.run") as run:
            run.return_value = type("Completed", (), {"returncode": 0})()
            host_runtime._install_bootstrap_pip(python, wheel, lock)
        args, kwargs = run.call_args
        self.assertEqual(args[0][0:3], [str(python), "-m", "pip"])
        self.assertIn("--no-index", args[0])
        self.assertIn("--require-hashes", args[0])
        self.assertEqual(kwargs["env"]["PYTHONPATH"], str(wheel))
        self.assertEqual(kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertIs(kwargs["check"], False)

    def test_locked_python_checks_do_not_write_unapproved_bytecode(self):
        with patch("deploy.mcp.host_runtime.subprocess.run") as run:
            run.return_value = type("Completed", (), {"returncode": 0})()
            host_runtime._run("/venv/bin/python", "-m", "pip", "check")
        self.assertEqual(run.call_args.kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")

    def test_bootstrap_pip_failure_has_sanitized_stage_code(self):
        python = Path("/opt/mcp/releases/mcp-1234567/venv/bin/python")
        wheel = Path("/tmp/stage/installer-wheelhouse/pip-25.3-py3-none-any.whl")
        lock = Path("/tmp/stage/installer-requirements.lock")
        with patch("deploy.mcp.host_runtime.subprocess.run") as run:
            run.return_value = type("Completed", (), {"returncode": 1})()
            with self.assertRaisesRegex(OperationError, "mcp_installer_tool_install_failed"):
                host_runtime._install_bootstrap_pip(python, wheel, lock)

    def test_installer_version_probe_does_not_write_unapproved_bytecode(self):
        release = Path("/opt/mcp/releases/mcp-1234567")
        python = release / "venv/bin/python"
        package = release / "venv/lib/python3.11/site-packages/pip"
        with patch("deploy.mcp.host_runtime.subprocess.run") as run:
            run.return_value = type("Completed", (), {
                "stdout": f"pip 25.3 from {package} (python 3.11)\n",
                "returncode": 0,
            })()
            host_runtime._verify_installer_version(python, release)
        self.assertEqual(run.call_args.kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")

    def test_venv_creation_failure_has_sanitized_stage_code(self):
        with patch("deploy.mcp.host_runtime.subprocess.run",
                   side_effect=host_runtime.subprocess.CalledProcessError(1, "venv")):
            with self.assertRaisesRegex(OperationError, "mcp_venv_create_failed"):
                host_runtime._create_venv(Path("/opt/mcp/releases/mcp-1234567/venv"))

    def test_unit_keeps_sandbox_supported_by_ct47000(self):
        unit = (Path(__file__).resolve().parents[1] /
                "47flare-mission-control-mcp.service").read_text(encoding="utf-8")
        self.assertNotIn("ProtectKernelTunables=yes", unit)
        self.assertNotIn("ProtectControlGroups=yes", unit)
        self.assertIn("NoNewPrivileges=yes", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("CapabilityBoundingSet=\n", unit)
        self.assertIn("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", unit)
        self.assertIn("ExecStartPost=/opt/47flare-core-standalone/mcp/current/venv/bin/mission-control-mcp-healthcheck", unit)

    def make_bundle(self, directory, name="requirements.lock", kind=tarfile.REGTYPE):
        files = {
            "requirements.lock": b"locked==1.0 --hash=sha256:00\n",
            "47flare-mission-control-mcp.service": b"[Service]\nUser=flarecore\n",
            "wheelhouse/runtime-1-py3-none-any.whl": b"synthetic runtime wheel",
            host_runtime.INSTALLER_LOCK_MEMBER: b"synthetic installer lock",
            host_runtime.INSTALLER_WHEEL_MEMBER: b"synthetic installer wheel",
        }
        if name != "requirements.lock":
            files[name] = b"path check"
        manifest = {"format": 1, "source_commit": "1" * 40, "release": "mcp-1234567",
                    "files": {entry: hashlib.sha256(data).hexdigest()
                              for entry, data in files.items()}}
        path = Path(directory) / "bundle.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            raw = json.dumps(manifest).encode()
            item = tarfile.TarInfo("manifest.json")
            item.size = len(raw)
            archive.addfile(item, io.BytesIO(raw))
            for entry, payload in files.items():
                item = tarfile.TarInfo(entry)
                if entry == name:
                    item.type = kind
                item.size = len(payload)
                archive.addfile(item, io.BytesIO(payload))
        return path

    def approved_bundle_context(self):
        lock_data = b"synthetic installer lock"
        wheel_data = b"synthetic installer wheel"
        approved = {"mcp-1234567": {
            "source_commit": "1" * 40,
            "installer_lock_sha256": hashlib.sha256(lock_data).hexdigest(),
            "installer_wheel_sha256": hashlib.sha256(wheel_data).hexdigest(),
        }}
        return patch.dict(host_runtime.APPROVED_MCP_RELEASES, approved, clear=True)

    def test_accepts_regular_allowlisted_bundle_with_matching_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            bundle = self.make_bundle(stage)
            with patch("deploy.mcp.host_runtime.STAGING", stage):
                with self.approved_bundle_context():
                    manifest, files = _manifest_and_files(bundle, hashlib.sha256(bundle.read_bytes()).hexdigest())
            self.assertEqual(manifest["release"], "mcp-1234567")
            self.assertEqual(files["requirements.lock"], b"locked==1.0 --hash=sha256:00\n")
            self.assertIn(host_runtime.INSTALLER_WHEEL_MEMBER, files)

    def test_rejects_path_traversal_and_non_regular_tar_members(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            bad = self.make_bundle(stage, "../escape")
            with patch("deploy.mcp.host_runtime.STAGING", stage):
                with self.approved_bundle_context():
                    with self.assertRaises(OperationError):
                        _manifest_and_files(bad, hashlib.sha256(bad.read_bytes()).hexdigest())
            link = self.make_bundle(stage, "requirements.lock", tarfile.SYMTYPE)
            with patch("deploy.mcp.host_runtime.STAGING", stage):
                with self.approved_bundle_context():
                    with self.assertRaises(OperationError):
                        _manifest_and_files(link, hashlib.sha256(link.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
