import csv
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import Mock, patch

from deploy.mcp import host_runtime
from deploy.mcp.host_runtime import OperationError


class ApprovedRuntimeProvenanceTests(unittest.TestCase):
    def test_release_pin_matches_verified_linux_bundle_and_console_wrappers(self):
        approved = host_runtime.APPROVED_MCP_RELEASES["mcp-07b618f"]
        self.assertEqual(approved["source_commit"], "f7a1c379c924e046742b0286a3a5c979fdd80095")
        self.assertEqual(approved["mcp_wheel_source_commit"], "07b618f7906622cc89cd8e084188eaa9c4c5c649")
        self.assertNotEqual(approved["source_commit"], approved["mcp_wheel_source_commit"])
        self.assertEqual(approved["bundle_sha256"],
                         "a51f01d4e52c1770ab9bd108569287187a021446c666851af1a77887f406fc85")
        self.assertEqual(set(approved["console_scripts"]), {
            "httpx2", "idna", "jsonschema", "mcp", "mission-control-mcp",
            "mission-control-mcp-check", "mission-control-mcp-healthcheck", "uvicorn",
        })
        self.assertEqual(approved["console_scripts"]["mission-control-mcp"], {
            "entry_point": "mission_control_mcp.server:main",
            "normalized_sha256": "bcf6a5267f322c8defff0b52080fd8059f583c2d7017f37757f7c7f801ab0d43",
        })
        self.assertEqual(approved["console_scripts"]["mcp"], {
            "entry_point": "mcp.cli:app [cli]",
            "normalized_sha256": "4cad19dce270908c85d7c9ef941e450d943506acba958907cd9b19a66f99048f",
        })
        self.assertEqual(approved["console_scripts"], {
            "httpx2": {
                "entry_point": "httpx2._main:main",
                "normalized_sha256": "d8ddd6f0165187ef9f74c7b1ac9e67cbb14fd9007502b7ac6d7f9a50e7236807",
            },
            "idna": {
                "entry_point": "idna.cli:main",
                "normalized_sha256": "019ed2dd2dda8502f18ab04ca9723b7960f911917d147f0f9cbba4935d1cb795",
            },
            "jsonschema": {
                "entry_point": "jsonschema.cli:main",
                "normalized_sha256": "ffe53d8887014017a715ca161fc986d3f0d53391c81ff0146e4ad1f4de73c38a",
            },
            "mcp": {
                "entry_point": "mcp.cli:app [cli]",
                "normalized_sha256": "4cad19dce270908c85d7c9ef941e450d943506acba958907cd9b19a66f99048f",
            },
            "mission-control-mcp": {
                "entry_point": "mission_control_mcp.server:main",
                "normalized_sha256": "bcf6a5267f322c8defff0b52080fd8059f583c2d7017f37757f7c7f801ab0d43",
            },
            "mission-control-mcp-check": {
                "entry_point": "mission_control_mcp.server:check_main",
                "normalized_sha256": "889f9a658bf75ed5649d8ba6846ec3b369c4fc22063e8e8d09ed39f10e4090fe",
            },
            "mission-control-mcp-healthcheck": {
                "entry_point": "mission_control_mcp.healthcheck:main",
                "normalized_sha256": "cfe1d6204b3d274267b1f9bf35b1aaed7ea5060697f415eda8798a28990540a9",
            },
            "uvicorn": {
                "entry_point": "uvicorn.main:main",
                "normalized_sha256": "a4ad9143c9192f40ec55e13c42358037c40aec16016caa5c65089c55d8a6f370",
            },
        })


def _b64(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")


@unittest.skipUnless(os.name == "posix", "installed provenance inventory is Linux-only")
class InstalledPayloadVerificationTests(unittest.TestCase):
    def make_release(self, root: Path):
        release = root / "mcp-1234567"
        site = release / "venv/lib/python3.11/site-packages"
        bin_dir = release / "venv/bin"
        wheelhouse = release / "wheelhouse"
        site.mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        wheelhouse.mkdir()
        (release / "venv/pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        (release / "requirements.lock").write_bytes(b"placeholder\n")

        dist = "sample_pkg-1.0.dist-info"
        wheel_members = {
            "sample_pkg/__init__.py": b"VALUE = 1\n",
            f"{dist}/METADATA": b"Metadata-Version: 2.1\nName: sample-pkg\nVersion: 1.0\n\n",
            f"{dist}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n",
            f"{dist}/entry_points.txt": b"[console_scripts]\nsample-command = sample_pkg:main\n",
            f"{dist}/RECORD": b"",
        }
        wheel = wheelhouse / "sample_pkg-1.0-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in wheel_members.items():
                archive.writestr(name, data)
        wheel_sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
        (release / "requirements.lock").write_text(
            f"sample-pkg==1.0 --hash=sha256:{wheel_sha}\n", encoding="utf-8")

        for name, data in wheel_members.items():
            if name.endswith("/RECORD"):
                continue
            target = site / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for name, data in ((f"{dist}/INSTALLER", b"pip\n"), (f"{dist}/REQUESTED", b"")):
            (site / name).write_bytes(data)
        script = bin_dir / "sample-command"
        script.write_text("#!" + str(bin_dir / "python") + "\nfrom sample_pkg import main\n", encoding="utf-8")
        script.chmod(0o755)
        for name in ("activate", "activate.csh", "activate.fish", "Activate.ps1",
                     "python", "python3", "python3.11"):
            path = bin_dir / name
            path.write_text("synthetic bootstrap\n", encoding="utf-8")
        for path in [release, release / "venv", release / "venv/lib", release / "venv/lib/python3.11",
                     site, *site.rglob("*"), bin_dir, *bin_dir.iterdir(), wheelhouse, wheel, release / "requirements.lock"]:
            if path.is_file():
                path.chmod(0o644)
            elif path.is_dir():
                path.chmod(0o755)
        (bin_dir / "sample-command").chmod(0o755)
        release.chmod(0o755)

        rows = []
        for name, data in wheel_members.items():
            if name.endswith("/RECORD"):
                continue
            rows.append([name, "sha256=" + _b64(data), str(len(data))])
        for name, data in ((f"{dist}/INSTALLER", b"pip\n"), (f"{dist}/REQUESTED", b"")):
            rows.append([name, "sha256=" + _b64(data), str(len(data))])
        script_rel = "../../../bin/sample-command"
        script_bytes = script.read_bytes()
        rows.append([script_rel, "sha256=" + _b64(script_bytes), str(len(script_bytes))])
        rows.append([f"{dist}/RECORD", "", ""])
        record = io.StringIO(newline="")
        csv.writer(record, lineterminator="\n").writerows(rows)
        (site / f"{dist}/RECORD").write_text(record.getvalue(), encoding="utf-8", newline="")
        return release, site, wheel, script

    @contextlib.contextmanager
    def approved_receipt_context(self, release: Path, bundle_sha: str):
        _, wheel_hashes = host_runtime._verify_runtime_payload(release)
        script = release / "venv/bin/sample-command"
        expected_shebang = ("#!" + str(release / "venv/bin/python") + "\n").encode("utf-8")
        normalized_script = b"#!${VENV}/bin/python\n" + script.read_bytes()[len(expected_shebang):]
        unit = release.parent / "47flare-mission-control-mcp.service"
        unit.write_bytes(b"[Service]\nUser=flarecore\n")
        unit.chmod(0o644)
        approved = {"mcp-1234567": {
            "source_commit": "1" * 40,
            "mcp_wheel_source_commit": "2" * 40,
            "bundle_sha256": bundle_sha,
            "mcp_wheel_sha256": next(iter(wheel_hashes.values())),
            "requirements_lock_sha256": hashlib.sha256(
                (release / "requirements.lock").read_bytes()).hexdigest(),
            "installer_lock_sha256": host_runtime.INSTALLER_LOCK_SHA256,
            "installer_wheel_sha256": host_runtime.INSTALLER_WHEEL_SHA256,
            "console_scripts": {"sample-command": {
                "entry_point": "sample_pkg:main",
                "normalized_sha256": hashlib.sha256(normalized_script).hexdigest(),
            }},
            "service_unit_sha256": hashlib.sha256(unit.read_bytes()).hexdigest(),
        }}
        process_result = type("CommandResult", (), {
            "returncode": 0,
            "stdout": (f"FragmentPath={unit}\nDropInPaths=\n"
                       "NeedDaemonReload=no\nLoadState=loaded\n"),
        })()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(host_runtime.APPROVED_MCP_RELEASES, approved, clear=True))
            stack.enter_context(patch.object(host_runtime, "MCP_UNIT", unit))
            stack.enter_context(patch("deploy.mcp.host_runtime.subprocess.run", return_value=process_result))
            yield unit

    def test_exact_locked_wheel_payload_and_generated_script_record_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            release, _, _, _ = self.make_release(Path(directory))
            count, wheel_hashes = host_runtime._verify_runtime_payload(release)
            self.assertEqual(count, 7)
            self.assertEqual(len(wheel_hashes), 1)

    def test_simultaneous_package_and_record_tamper_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            release, site, _, _ = self.make_release(Path(directory))
            package = site / "sample_pkg/__init__.py"
            package.write_bytes(b"VALUE = 999\n")
            record_path = site / "sample_pkg-1.0.dist-info/RECORD"
            rows = list(csv.reader(record_path.open("r", encoding="utf-8", newline="")))
            for row in rows:
                if row[0] == "sample_pkg/__init__.py":
                    row[1] = "sha256=" + _b64(package.read_bytes())
                    row[2] = str(package.stat().st_size)
            stream = io.StringIO(newline="")
            csv.writer(stream, lineterminator="\n").writerows(rows)
            record_path.write_text(stream.getvalue(), encoding="utf-8", newline="")
            with self.assertRaisesRegex(OperationError, "installed_payload_mismatch"):
                host_runtime._verify_runtime_payload(release)

    def test_console_wrapper_and_rewritten_record_must_match_approved_pip_output(self):
        with tempfile.TemporaryDirectory() as directory:
            release, site, _, script = self.make_release(Path(directory))
            data = script.read_bytes()
            venv_prefix = ("#!" + str(release / "venv/bin/python") + "\n").encode("utf-8")
            normalized = b"#!${VENV}/bin/python\n" + data[len(venv_prefix):]
            approved = {"console_scripts": {"sample-command": {
                "entry_point": "sample_pkg:main",
                "normalized_sha256": hashlib.sha256(normalized).hexdigest(),
            }}}
            host_runtime._verify_runtime_payload(release, approved)

            script.write_bytes(venv_prefix + b"from evil import run\n")
            record_path = site / "sample_pkg-1.0.dist-info/RECORD"
            rows = list(csv.reader(record_path.open("r", encoding="utf-8", newline="")))
            for row in rows:
                if row[0] == "../../../bin/sample-command":
                    row[1] = "sha256=" + _b64(script.read_bytes())
                    row[2] = str(script.stat().st_size)
            stream = io.StringIO(newline="")
            csv.writer(stream, lineterminator="\n").writerows(rows)
            record_path.write_text(stream.getvalue(), encoding="utf-8", newline="")
            with self.assertRaisesRegex(OperationError, "console_script_mismatch"):
                host_runtime._verify_runtime_payload(release, approved)

    def test_extra_pth_and_egg_link_are_rejected(self):
        for extra in ("surprise.pth", "surprise.egg-link"):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as directory:
                release, site, _, _ = self.make_release(Path(directory))
                (site / extra).write_text("import attacker\n", encoding="utf-8")
                with self.assertRaisesRegex(OperationError, "import_hook_forbidden"):
                    host_runtime._verify_runtime_payload(release)

    def test_release_inventory_rejects_untracked_top_level_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            release, _, _, _ = self.make_release(Path(directory))
            (release / "unexpected.txt").write_text("not in release contract", encoding="utf-8")
            with self.assertRaisesRegex(OperationError, "top_level_inventory_mismatch"):
                host_runtime._release_inventory(release, include_receipt=False)

    def test_runtime_payload_rejects_venv_library_symlink(self):
        if os.name != "posix":
            self.skipTest("symlink semantics are verified on Linux")
        with tempfile.TemporaryDirectory() as directory:
            release, _, _, _ = self.make_release(Path(directory))
            lib = release / "venv/lib"
            moved = release / "venv/lib-real"
            lib.rename(moved)
            lib.symlink_to(moved, target_is_directory=True)
            with self.assertRaisesRegex(OperationError, "venv_path_invalid"):
                host_runtime._verify_runtime_payload(release)

    def test_record_accepts_empty_or_valid_wrapper_hash_but_rejects_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            release, site, _, script = self.make_release(Path(directory))
            record_path = site / "sample_pkg-1.0.dist-info/RECORD"
            rows = list(csv.reader(record_path.open("r", encoding="utf-8", newline="")))
            for row in rows:
                if row[0] == "../../../bin/sample-command":
                    row[1], row[2] = "", ""
            stream = io.StringIO(newline="")
            csv.writer(stream, lineterminator="\n").writerows(rows)
            record_path.write_text(stream.getvalue(), encoding="utf-8", newline="")
            host_runtime._verify_runtime_payload(release)

            rows = list(csv.reader(record_path.open("r", encoding="utf-8", newline="")))
            for row in rows:
                if row[0] == "../../../bin/sample-command":
                    data = script.read_bytes()
                    row[1], row[2] = "sha256=" + _b64(data), str(len(data))
            stream = io.StringIO(newline="")
            csv.writer(stream, lineterminator="\n").writerows(rows)
            record_path.write_text(stream.getvalue(), encoding="utf-8", newline="")
            host_runtime._verify_runtime_payload(release)

            rows = list(csv.reader(record_path.open("r", encoding="utf-8", newline="")))
            for row in rows:
                if row[0] == "../../../bin/sample-command":
                    row[2] = ""
            stream = io.StringIO(newline="")
            csv.writer(stream, lineterminator="\n").writerows(rows)
            record_path.write_text(stream.getvalue(), encoding="utf-8", newline="")
            with self.assertRaisesRegex(OperationError, "record_fields_partial"):
                host_runtime._verify_runtime_payload(release)

    def test_receipt_binds_approved_bundle_and_detects_receipt_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            release, _, _, _ = self.make_release(Path(directory))
            bundle_sha = "a" * 64
            manifest = {"release": "mcp-1234567", "source_commit": "1" * 40}
            with self.approved_receipt_context(release, bundle_sha):
                host_runtime._write_install_receipt(release, manifest, bundle_sha)
                receipt = host_runtime._verify_release_receipt(release, "mcp-1234567")
                self.assertIs(receipt["archive_hash_attested"], False)
                self.assertEqual(receipt["source_commit"], "1" * 40)
                self.assertEqual(receipt["mcp_wheel_source_commit"], "2" * 40)
                receipt["archive_hash_attested"] = True
                host_runtime._receipt_path(release).write_text(
                    json.dumps(receipt), encoding="utf-8")
                with self.assertRaisesRegex(OperationError, "receipt_binding_invalid"):
                    host_runtime._verify_release_receipt(release, "mcp-1234567")

    def test_receipt_detects_installed_payload_change_after_install(self):
        with tempfile.TemporaryDirectory() as directory:
            release, site, _, _ = self.make_release(Path(directory))
            bundle_sha = "b" * 64
            manifest = {"release": "mcp-1234567", "source_commit": "1" * 40}
            with self.approved_receipt_context(release, bundle_sha):
                host_runtime._write_install_receipt(release, manifest, bundle_sha)
                (site / "sample_pkg/__init__.py").write_bytes(b"VALUE = 2\n")
                with self.assertRaisesRegex(OperationError, "installed_payload_mismatch"):
                    host_runtime._verify_release_receipt(release, "mcp-1234567")

    def test_receipt_rejects_systemd_dropins_and_wrong_fragment(self):
        with tempfile.TemporaryDirectory() as directory:
            release, _, _, _ = self.make_release(Path(directory))
            bundle_sha = "c" * 64
            manifest = {"release": "mcp-1234567", "source_commit": "1" * 40}
            with self.approved_receipt_context(release, bundle_sha) as unit:
                host_runtime._write_install_receipt(release, manifest, bundle_sha)
                for stdout in (
                    (f"FragmentPath={unit}\nDropInPaths=/etc/systemd/system/47flare-mission-control-mcp.service.d/override.conf\n"
                     "NeedDaemonReload=no\nLoadState=loaded\n"),
                    ("FragmentPath=/tmp/other.service\nDropInPaths=\n"
                     "NeedDaemonReload=no\nLoadState=loaded\n"),
                    (f"FragmentPath={unit}\nDropInPaths=\n"
                     "NeedDaemonReload=yes\nLoadState=loaded\n"),
                ):
                    with patch("deploy.mcp.host_runtime.subprocess.run", return_value=type(
                            "CommandResult", (), {"returncode": 0, "stdout": stdout})()):
                        with self.assertRaisesRegex(OperationError, "systemd_unit_override"):
                            host_runtime._verify_release_receipt(release, "mcp-1234567")

    def test_unit_hash_and_permissions_are_checked_before_receipt(self):
        if os.name != "posix":
            self.skipTest("root ownership/mode are verified on Linux")
        with tempfile.TemporaryDirectory() as directory:
            release, _, _, _ = self.make_release(Path(directory))
            with self.approved_receipt_context(release, "d" * 64) as unit:
                unit.write_bytes(b"[Service]\nUser=wrong\n")
                with self.assertRaisesRegex(OperationError, "approved_payload_mismatch|unit_hash_mismatch"):
                    host_runtime._write_install_receipt(
                        release,
                        {"release": "mcp-1234567", "source_commit": "1" * 40},
                        "d" * 64,
                    )

class ReadOnlyLockTests(unittest.TestCase):
    def test_runtime_mutations_share_official_deployment_lock(self):
        self.assertEqual(
            host_runtime.LOCK,
            Path("/run/lock/47flare-plugin-deploy.lock"),
        )

    def test_missing_read_lock_does_not_create_directory_or_file(self):
        with tempfile.TemporaryDirectory() as directory:
            absent = Path(directory) / "missing-parent/host.lock"
            with patch.object(host_runtime, "LOCK", absent):
                with patch("deploy.mcp.host_runtime._require_root"):
                    with patch.dict(sys.modules, {"fcntl": type("Fcntl", (), {"LOCK_SH": 1, "LOCK_NB": 2})()}):
                        with self.assertRaisesRegex(OperationError, "read_lock_unavailable"):
                            host_runtime.verify_installed()
            self.assertFalse(absent.parent.exists())


class InstallerToolValidationTests(unittest.TestCase):
    def test_installer_tool_lock_and_wheel_are_separate_and_exact(self):
        with tempfile.TemporaryDirectory() as directory:
            wheel = Path(directory) / "pip-25.3-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("pip-25.3.dist-info/METADATA",
                                 "Metadata-Version: 2.1\nName: pip\nVersion: 25.3\n\n")
                archive.writestr("pip/__init__.py", "__version__ = '25.3'\n")
            wheel_data = wheel.read_bytes()
            lock_data = ("# Installer-only tooling.\n"
                         "pip==25.3 --hash=sha256:" + hashlib.sha256(wheel_data).hexdigest() + "\n").encode()
            with patch.object(host_runtime, "INSTALLER_LOCK_SHA256", hashlib.sha256(lock_data).hexdigest()), \
                    patch.object(host_runtime, "INSTALLER_WHEEL_SHA256", hashlib.sha256(wheel_data).hexdigest()):
                host_runtime._validate_installer_tool(lock_data, wheel_data)
                with self.assertRaisesRegex(OperationError, "installer_tool_pin_mismatch"):
                    host_runtime._validate_installer_tool(lock_data, wheel_data + b"tamper")


class InstallCurrentStatePreflightTests(unittest.TestCase):
    def make_tree(self, root: Path):
        mcp_root = root / "mcp"
        releases = mcp_root / "releases"
        staging = root / "staging"
        releases.mkdir(parents=True, exist_ok=True)
        staging.mkdir(exist_ok=True)
        return mcp_root, releases, staging

    def assert_rejected_before_backup(self, root: Path, release: str, reason: str):
        mcp_root, releases, staging = self.make_tree(root)
        backup = Mock()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
            stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
            stack.enter_context(patch.object(host_runtime, "STAGING", staging))
            stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
            stack.enter_context(patch("deploy.mcp.host_runtime._lock", return_value=contextlib.nullcontext()))
            stack.enter_context(patch("deploy.mcp.host_runtime._state_backup", backup))
            stack.enter_context(patch.dict(host_runtime.APPROVED_MCP_RELEASES, {
                release: {"bundle_sha256": "a" * 64}
            }, clear=True))
            with self.assertRaisesRegex(OperationError, reason):
                host_runtime.install("unused-bundle", "a" * 64, release)
        backup.assert_not_called()
        self.assertEqual(list(staging.iterdir()), [])
        self.assertFalse((releases / release).exists())

    def test_non_symlink_current_is_rejected_before_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root, _, _ = self.make_tree(root)
            (mcp_root / "current").write_text("unexpected file", encoding="utf-8")
            self.assert_rejected_before_backup(root, "mcp-1234567", "mcp_current_not_symlink")

    def test_pending_current_transition_paths_are_rejected_before_backup(self):
        for pending_name in (".current-new", ".current-rollback"):
            with self.subTest(pending_name=pending_name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                mcp_root, _, _ = self.make_tree(root)
                (mcp_root / pending_name).write_text("pending", encoding="utf-8")
                self.assert_rejected_before_backup(
                    root, "mcp-1234567", "mcp_current_transition_pending")

    def test_existing_release_destination_is_rejected_before_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root, releases, staging = self.make_tree(root)
            release_dir = releases / "mcp-1234567"
            release_dir.mkdir()
            backup = Mock()
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
                stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
                stack.enter_context(patch.object(host_runtime, "STAGING", staging))
                stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
                stack.enter_context(patch("deploy.mcp.host_runtime._lock", return_value=contextlib.nullcontext()))
                stack.enter_context(patch("deploy.mcp.host_runtime._state_backup", backup))
                stack.enter_context(patch.dict(host_runtime.APPROVED_MCP_RELEASES, {
                    "mcp-1234567": {"bundle_sha256": "a" * 64}
                }, clear=True))
                with self.assertRaisesRegex(OperationError, "mcp_release_already_exists"):
                    host_runtime.install("unused-bundle", "a" * 64, "mcp-1234567")
            backup.assert_not_called()
            self.assertTrue(release_dir.is_dir())
            self.assertEqual(list(staging.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "symlink target validation is verified on Linux")
    def test_current_symlink_to_outside_target_is_rejected_before_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root, _, _ = self.make_tree(root)
            outside = root / "outside-release"
            outside.mkdir()
            (mcp_root / "current").symlink_to(outside, target_is_directory=True)
            self.assert_rejected_before_backup(root, "mcp-1234567", "mcp_current_target_invalid")


class InstallStagingFailureTests(unittest.TestCase):
    def test_invalid_wheel_member_during_staging_preserves_original_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            staging = root / "staging"
            releases.mkdir(parents=True)
            staging.mkdir()
            unit = root / "etc/47flare-mission-control-mcp.service"
            expected_unit = (
                "[Service]\nUser=flarecore\nEnvironmentFile=" + str(host_runtime.MCP_ENV)
                + "\nExecStartPre=/bin/true\nExecStartPost=/bin/true\n"
            ).encode("utf-8")
            release = "mcp-2222222"
            bundle_sha = "e" * 64
            manifest = {"release": release, "source_commit": "2" * 40}
            bundle_files = {
                "47flare-mission-control-mcp.service": expected_unit,
                "requirements.lock": b"runtime==1 --hash=sha256:" + b"5" * 64 + b"\n",
                "wheelhouse/not a wheel.whl": b"invalid member name",
                host_runtime.INSTALLER_LOCK_MEMBER: b"synthetic installer lock",
                host_runtime.INSTALLER_WHEEL_MEMBER: b"synthetic installer wheel",
            }
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
                stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
                stack.enter_context(patch.object(host_runtime, "STAGING", staging))
                stack.enter_context(patch.object(host_runtime, "MCP_UNIT", unit))
                stack.enter_context(patch.dict(host_runtime.APPROVED_MCP_RELEASES, {
                    release: {
                        "bundle_sha256": bundle_sha,
                        "source_commit": "2" * 40,
                        "service_unit_sha256": hashlib.sha256(expected_unit).hexdigest(),
                    }
                }, clear=True))
                stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
                stack.enter_context(patch("deploy.mcp.host_runtime._lock", return_value=contextlib.nullcontext()))
                discovery = stack.enter_context(patch(
                    "deploy.mcp.host_runtime._http_status", return_value=200))
                stack.enter_context(patch("deploy.mcp.host_runtime._validate_runtime_config",
                                          return_value="127.0.0.1"))
                stack.enter_context(patch("deploy.mcp.host_runtime._validate_installer_tool"))
                stack.enter_context(patch("deploy.mcp.host_runtime._manifest_and_files",
                                          return_value=(manifest, bundle_files)))
                stack.enter_context(patch("deploy.mcp.host_runtime._state_backup", return_value="synthetic-backup"))
                stack.enter_context(patch("deploy.mcp.host_runtime._unit_state", return_value=(True, True)))
                stack.enter_context(patch("deploy.mcp.host_runtime._begin_install_recovery",
                                          return_value={"backup_id": "synthetic-backup", "release": release,
                                                        "status": "in_progress", "original_failure": None}))
                stack.enter_context(patch("deploy.mcp.host_runtime._write_recovery_journal"))
                def recover_install(_backup_id, _release, _original_failure=None):
                    shutil.rmtree(releases / release, ignore_errors=True)
                    for child in staging.iterdir():
                        shutil.rmtree(child, ignore_errors=True)
                    return {"status": "recovered"}
                stack.enter_context(patch("deploy.mcp.host_runtime._recover_install_transaction",
                                          side_effect=recover_install))
                run = stack.enter_context(patch("deploy.mcp.host_runtime._run"))
                restore = stack.enter_context(patch("deploy.mcp.host_runtime._restore_config_unit_only"))
                with self.assertRaisesRegex(OperationError, "mcp_install_failed_recovered_mcp_bundle_wheel_name_invalid"):
                    host_runtime.install(str(staging / "candidate.tar.gz"), bundle_sha, release)

            self.assertFalse((releases / release).exists())
            self.assertEqual(list(staging.iterdir()), [])
            run.assert_not_called()
            restore.assert_not_called()
            discovery.assert_called_once_with(host_runtime.LOCAL_CORE_OAUTH_DISCOVERY)


class CurrentSymlinkSwitchTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "symlink replacement behavior is verified on Linux")
    def test_failed_atomic_replace_removes_only_new_link_and_preserves_current(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            releases = root / "releases"
            releases.mkdir()
            old_release = releases / "mcp-1111111"
            new_release = releases / "mcp-2222222"
            old_release.mkdir()
            new_release.mkdir()
            current = root / "current"
            current_new = root / ".current-new"
            current.symlink_to(old_release, target_is_directory=True)
            old_target = os.readlink(current)

            def create_link_file(target, link_path):
                Path(link_path).write_text(str(target), encoding="utf-8")

            with patch("deploy.mcp.host_runtime.os.symlink", side_effect=create_link_file), \
                    patch("deploy.mcp.host_runtime.os.replace", side_effect=OSError("synthetic replace failure")):
                with self.assertRaisesRegex(OSError, "synthetic replace failure"):
                    host_runtime._switch_current_symlink(current_new, current, new_release)

            self.assertFalse(os.path.lexists(current_new))
            self.assertTrue(current.is_symlink())
            self.assertEqual(os.readlink(current), old_target)


@unittest.skipUnless(os.name == "posix", "install rollback filesystem behavior is verified on Linux")
class InstallRollbackReceiptTests(unittest.TestCase):
    def make_release(self, root: Path):
        return InstalledPayloadVerificationTests().make_release(root)

    @contextlib.contextmanager
    def approved_receipt_context(self, release: Path, bundle_sha: str):
        with InstalledPayloadVerificationTests().approved_receipt_context(
                release, bundle_sha) as unit:
            yield unit

    def test_receipt_failure_restores_old_unit_and_current_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            staging = root / "staging"
            unit = root / "etc/47flare-mission-control-mcp.service"
            releases.mkdir(parents=True)
            staging.mkdir()
            old_release = releases / "mcp-1111111"
            old_release.mkdir()
            current = mcp_root / "current"
            current.symlink_to(old_release, target_is_directory=True)
            unit.parent.mkdir(parents=True)
            old_unit = b"[Service]\nUser=old-flarecore\n"
            unit.write_bytes(old_unit)
            unit.chmod(0o644)
            # Use the repository service unit so this rollback test passes the
            # real install preflight contract and reaches the receipt failure path.
            expected_unit = (
                Path(__file__).resolve().parents[1] / "47flare-mission-control-mcp.service"
            ).read_bytes()
            release = "mcp-2222222"
            bundle_sha = "e" * 64
            approved = {release: {
                "source_commit": "2" * 40,
                "bundle_sha256": bundle_sha,
                "mcp_wheel_sha256": "3" * 64,
                "requirements_lock_sha256": "4" * 64,
                "installer_lock_sha256": host_runtime.INSTALLER_LOCK_SHA256,
                "installer_wheel_sha256": host_runtime.INSTALLER_WHEEL_SHA256,
                "console_scripts": {},
                "service_unit_sha256": hashlib.sha256(expected_unit).hexdigest(),
            }}
            manifest = {"release": release, "source_commit": "2" * 40}
            bundle_files = {
                "47flare-mission-control-mcp.service": expected_unit,
                "requirements.lock": b"runtime==1 --hash=sha256:" + b"5" * 64 + b"\n",
                "wheelhouse/runtime-1-py3-none-any.whl": b"synthetic wheel",
                host_runtime.INSTALLER_LOCK_MEMBER: b"synthetic installer lock",
                host_runtime.INSTALLER_WHEEL_MEMBER: b"synthetic installer wheel",
            }

            def create_fake_venv(path):
                (path / "bin").mkdir(parents=True)
                (path / "lib/python3.11/site-packages").mkdir(parents=True)
                (path / "bin/python").write_bytes(b"python")

            def restore_unit(_backup_id):
                unit.write_bytes(old_unit)
                unit.chmod(0o644)

            def recovered(_backup_id, _release, _original_failure=None):
                restore_unit(_backup_id)
                shutil.rmtree(releases / release, ignore_errors=True)
                for child in staging.iterdir():
                    shutil.rmtree(child, ignore_errors=True)
                return {"status": "recovered"}

            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
                stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
                stack.enter_context(patch.object(host_runtime, "STAGING", staging))
                stack.enter_context(patch.object(host_runtime, "MCP_UNIT", unit))
                stack.enter_context(patch.dict(host_runtime.APPROVED_MCP_RELEASES, approved, clear=True))
                stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
                stack.enter_context(patch("deploy.mcp.host_runtime._lock", return_value=contextlib.nullcontext()))
                stack.enter_context(patch("deploy.mcp.host_runtime._http_status", return_value=200))
                stack.enter_context(patch("deploy.mcp.host_runtime._validate_runtime_config",
                                          return_value="127.0.0.1"))
                stack.enter_context(patch("deploy.mcp.host_runtime._validate_installer_tool"))
                stack.enter_context(patch("deploy.mcp.host_runtime._manifest_and_files",
                                          return_value=(manifest, bundle_files)))
                stack.enter_context(patch("deploy.mcp.host_runtime._state_backup", return_value="synthetic-backup"))
                stack.enter_context(patch("deploy.mcp.host_runtime._unit_state", return_value=(True, True)))
                stack.enter_context(patch("deploy.mcp.host_runtime._begin_install_recovery",
                                          return_value={"backup_id": "synthetic-backup", "release": release,
                                                        "status": "in_progress", "original_failure": None}))
                stack.enter_context(patch("deploy.mcp.host_runtime._write_recovery_journal"))
                stack.enter_context(patch("deploy.mcp.host_runtime._create_venv", side_effect=create_fake_venv))
                stack.enter_context(patch("deploy.mcp.host_runtime._run"))
                stack.enter_context(patch("deploy.mcp.host_runtime._install_bootstrap_pip"))
                # The fake venv has no executable pip; installer-version probing is outside this rollback test.
                stack.enter_context(patch("deploy.mcp.host_runtime._verify_installer_version"))
                stack.enter_context(patch("deploy.mcp.host_runtime._verify_effective_systemd_unit"))
                stack.enter_context(patch("deploy.mcp.host_runtime._write_install_receipt",
                                          side_effect=OperationError("synthetic_receipt_failure")))
                stack.enter_context(patch("deploy.mcp.host_runtime._restore_config_unit_only",
                                          side_effect=restore_unit))
                recovery = stack.enter_context(patch("deploy.mcp.host_runtime._recover_install_transaction",
                                                     side_effect=recovered))
                with self.assertRaisesRegex(OperationError,
                                            "mcp_install_failed_recovered_synthetic_receipt_failure"):
                    host_runtime.install(str(staging / "candidate.tar.gz"), bundle_sha, release)
                recovery.assert_called_once_with("synthetic-backup", release, "synthetic_receipt_failure")

            self.assertEqual(unit.read_bytes(), old_unit)
            self.assertEqual(Path(os.readlink(current)), old_release)
            self.assertFalse((releases / release).exists())


    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                         "verified receipt ownership requires Linux root")
    def test_verify_installed_accepts_the_approved_current_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            releases.mkdir(parents=True)
            releases.chmod(0o711)
            release, _, _, _ = self.make_release(releases)
            current = mcp_root / "current"
            current.symlink_to(release, target_is_directory=True)
            bundle_sha = "e" * 64
            manifest = {"release": release.name, "source_commit": "1" * 40}

            with self.approved_receipt_context(release, bundle_sha):
                host_runtime._write_install_receipt(release, manifest, bundle_sha)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
                    stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
                    stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
                    stack.enter_context(patch("deploy.mcp.host_runtime._shared_existing_lock",
                                              return_value=contextlib.nullcontext()))
                    receipt = host_runtime.verify_installed()

            self.assertEqual(receipt["release"], release.name)
            self.assertIs(receipt["archive_hash_attested"], False)

    @unittest.skipUnless(os.name == "posix", "symlink race is verified on Linux")
    def test_verify_installed_rejects_current_symlink_changed_mid_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            releases.mkdir(parents=True)
            releases.chmod(0o711)
            first = releases / "mcp-1111111"
            second = releases / "mcp-2222222"
            first.mkdir(parents=True)
            second.mkdir()
            current = mcp_root / "current"
            current.symlink_to(first, target_is_directory=True)

            def change_current(_release_dir, _expected_release):
                current.unlink()
                current.symlink_to(second, target_is_directory=True)
                return {"release": first.name}

            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
                stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
                stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
                stack.enter_context(patch("deploy.mcp.host_runtime._shared_existing_lock",
                                          return_value=contextlib.nullcontext()))
                stack.enter_context(patch("deploy.mcp.host_runtime._verify_release_receipt",
                                          side_effect=change_current))
                with self.assertRaisesRegex(OperationError, "mcp_current_changed_during_verify"):
                    host_runtime.verify_installed()

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                         "receipt permissions are verified on Linux as root")
    def test_verify_installed_rejects_malformed_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            releases.mkdir(parents=True)
            releases.chmod(0o711)
            release, _, _, _ = self.make_release(releases)
            receipt_path = host_runtime._receipt_path(release)
            receipt_path.write_text("{invalid json", encoding="utf-8")
            receipt_path.chmod(0o600)
            (mcp_root / "current").symlink_to(release, target_is_directory=True)

            with self.approved_receipt_context(release, "e" * 64):
                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
                    stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
                    stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
                    stack.enter_context(patch("deploy.mcp.host_runtime._shared_existing_lock",
                                              return_value=contextlib.nullcontext()))
                    with self.assertRaisesRegex(OperationError, "mcp_runtime_receipt_invalid"):
                        host_runtime.verify_installed()

    @unittest.skipUnless(os.name == "posix", "release selection is verified on Linux")
    def test_verify_installed_rejects_unapproved_current_release(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            release = releases / "mcp-9999999"
            release.mkdir(parents=True)
            releases.chmod(0o711)
            (mcp_root / "current").symlink_to(release, target_is_directory=True)

            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(host_runtime, "MCP_ROOT", mcp_root))
                stack.enter_context(patch.object(host_runtime, "RELEASES", releases))
                stack.enter_context(patch("deploy.mcp.host_runtime._require_root"))
                stack.enter_context(patch("deploy.mcp.host_runtime._shared_existing_lock",
                                          return_value=contextlib.nullcontext()))
                stack.enter_context(patch.dict(host_runtime.APPROVED_MCP_RELEASES, {}, clear=True))
                with self.assertRaisesRegex(OperationError, "mcp_release_not_approved"):
                    host_runtime.verify_installed()


if __name__ == "__main__":
    unittest.main()

