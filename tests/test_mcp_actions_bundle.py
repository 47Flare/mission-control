from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch


MODULE = Path(__file__).parents[1] / "dev" / "build_mcp_actions_bundle.py"
SPEC = importlib.util.spec_from_file_location("mcp_actions_bundle_test", MODULE)
BUNDLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUNDLE)


def make_wheel(path: Path, name: str, version: str) -> None:
    normalized = name.replace("-", "_").replace(".", "_")
    dist = f"{normalized}-{version}.dist-info"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{dist}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        archive.writestr(f"{dist}/WHEEL", "Wheel-Version: 1.0\n")


class MCPActionsBundleTests(unittest.TestCase):
    def test_workflow_pins_the_approved_lock_and_source_checkout(self):
        workflow = (Path(__file__).parents[1] / ".github" / "workflows" /
                    "patricia-linux-provenance.yml").read_text(encoding="utf-8")
        self.assertIn(BUNDLE.LOCK_SHA256, workflow)
        self.assertIn(BUNDLE.SOURCE_COMMIT, workflow)
        self.assertIn("mcp-actions-a.tar.gz", workflow)
        self.assertIn("provenance-bundle.json", workflow)

    def test_exact_thirty_package_wheelhouse_and_mcp_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            wheel_specs = [("47flare-mission-control-mcp", "0.3.0")]
            wheel_specs.extend((f"dependency-{index:02d}", "1.0.0") for index in range(29))
            lines = []
            wheels = {}
            for name, version in wheel_specs:
                filename = name.replace("-", "_") + f"-{version}-py3-none-any.whl"
                path = source / filename
                make_wheel(path, name, version)
                wheels[BUNDLE.normalize_name(name)] = path
                lines.append(f"{name}=={version} --hash=sha256:{BUNDLE.sha256_file(path)}")
            packages = BUNDLE.parse_lock(("\n".join(lines) + "\n").encode())
            target = root / "wheelhouse"
            target.mkdir()
            mcp_name = BUNDLE.normalize_name(wheel_specs[0][0])
            BUNDLE.copy_mcp_wheel(wheels[mcp_name], target, packages)
            for name, _version in wheel_specs[1:]:
                (target / wheels[BUNDLE.normalize_name(name)].name).write_bytes(
                    wheels[BUNDLE.normalize_name(name)].read_bytes())
            BUNDLE.verify_wheelhouse(target, packages)
            (target / "unexpected.pth").write_text("import os\n", encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_wheelhouse_member_invalid"):
                BUNDLE.verify_wheelhouse(target, packages)

    def test_lock_requires_exact_count_unique_packages_and_mcp(self):
        lines = [f"dependency-{index:02d}==1.0 --hash=sha256:{'a' * 64}" for index in range(30)]
        lines[0] = f"{BUNDLE.MCP_NAME}==0.3.0 --hash=sha256:{'b' * 64}"
        parsed = BUNDLE.parse_lock(("\n".join(lines) + "\n").encode())
        self.assertEqual(len(parsed), 30)
        with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_lock_count_mismatch"):
            BUNDLE.parse_lock(("\n".join(lines[:-1]) + "\n").encode())
        duplicate = list(lines)
        duplicate[-1] = duplicate[1]
        with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_lock_duplicate"):
            BUNDLE.parse_lock(("\n".join(duplicate) + "\n").encode())
        without_mcp = list(lines)
        without_mcp[0] = f"not-mcp==0.3.0 --hash=sha256:{'b' * 64}"
        with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_mcp_lock_entry_invalid"):
            BUNDLE.parse_lock(("\n".join(without_mcp) + "\n").encode())

    def test_wheelhouse_rejects_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "dep-1.0-py3-none-any.whl"
            make_wheel(path, "dep", "1.0")
            packages = [("dep", "1.0", hashlib.sha256(b"different").hexdigest(), "")]
            with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_wheelhouse_package_mismatch"):
                BUNDLE.verify_wheelhouse(root, packages)

    def test_installer_lock_is_separate_and_pins_only_pip(self):
        line = f"pip==25.3 --hash=sha256:{'a' * 64}\n"
        packages = BUNDLE.parse_lock(line.encode(), expected_count=1, require_mcp=False)
        self.assertEqual(len(packages), 1)
        self.assertEqual(BUNDLE.normalize_name(packages[0][0]), "pip")
        with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_lock_count_mismatch"):
            BUNDLE.parse_lock(line.encode(), expected_count=30, require_mcp=False)

    def test_installer_wheel_copy_and_inventory_are_pinned_separately(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "pip-25.3-py3-none-any.whl"
            make_wheel(source, "pip", "25.3")
            digest = BUNDLE.sha256_file(source)
            package = ("pip", "25.3", digest, f"pip==25.3 --hash=sha256:{digest}")
            target_dir = root / "installer-wheelhouse"
            target_dir.mkdir()
            with patch.object(BUNDLE, "INSTALLER_SHA256", digest):
                copied = BUNDLE.copy_installer_wheel(source, target_dir, package)
                checked = BUNDLE.verify_installer_wheelhouse(target_dir, package)
            self.assertEqual(copied, checked)
            self.assertEqual(BUNDLE.sha256_file(checked), digest)

    def test_installer_wheel_rejects_hash_or_identity_mismatch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "pip-25.3-py3-none-any.whl"
            make_wheel(source, "pip", "25.3")
            package = ("pip", "25.3", "0" * 64, "pip==25.3 --hash=sha256:" + "0" * 64)
            with patch.object(BUNDLE, "INSTALLER_SHA256", "0" * 64):
                with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_installer_wheel_hash_mismatch"):
                    BUNDLE.copy_installer_wheel(source, root, package)
            package = ("pip", "25.3", "a" * 64, "pip==25.3 --hash=sha256:" + "a" * 64)
            with patch.object(BUNDLE, "INSTALLER_SHA256", "a" * 64):
                with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_installer_wheel_hash_mismatch"):
                    BUNDLE.copy_installer_wheel(source, root, package)
            digest = BUNDLE.sha256_file(source)
            package = ("pip", "25.3", digest, f"pip==25.3 --hash=sha256:{digest}")
            wrong_identity = root / "other-25.3-py3-none-any.whl"
            make_wheel(wrong_identity, "other", "25.3")
            wrong_digest = BUNDLE.sha256_file(wrong_identity)
            package = ("pip", "25.3", wrong_digest,
                       f"pip==25.3 --hash=sha256:{wrong_digest}")
            with patch.object(BUNDLE, "INSTALLER_SHA256", wrong_digest):
                with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_installer_wheel_identity_mismatch"):
                    BUNDLE.copy_installer_wheel(wrong_identity, root, package)

    def test_console_script_manifest_is_derived_from_locked_wheel_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            wheelhouse = Path(temp)
            wheel = wheelhouse / "47flare_mission_control_mcp-0.3.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr(
                    "47flare_mission_control_mcp-0.3.0.dist-info/METADATA",
                    "Metadata-Version: 2.1\nName: 47flare-mission-control-mcp\nVersion: 0.3.0\n")
                archive.writestr(
                    "47flare_mission_control_mcp-0.3.0.dist-info/entry_points.txt",
                    "[console_scripts]\nmission-control-mcp = mission_control_mcp.cli:main\n")
            self.assertEqual(BUNDLE.console_script_entry_points(wheelhouse), {
                "mission-control-mcp": "mission_control_mcp.cli:main",
            })

    def test_console_script_pin_normalizes_only_the_pinned_venv_shebang(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            venv_python = Path("/tmp/isolated/venv/bin/python")
            script = root / "mission-control-mcp"
            body = b"from mission_control_mcp.cli import main\nmain()\n"
            script.write_bytes(b"#!" + os.fsencode(str(venv_python)) + b"\n" + body)
            script.chmod(0o755)
            normalized = BUNDLE.CONSOLE_SCRIPT_SHEBANG + body
            with patch.object(BUNDLE.os, "access", return_value=True):
                pin = BUNDLE.normalized_console_script_pin(
                    script, venv_python, "mission_control_mcp.cli:main")
            self.assertEqual(pin, {
                "entry_point": "mission_control_mcp.cli:main",
                "normalized_sha256": hashlib.sha256(normalized).hexdigest(),
            })

    def test_venv_bin_inventory_allows_only_console_scripts_and_standard_files(self):
        expected = BUNDLE.expected_venv_bin_entries({"mission-control-mcp"})
        self.assertIn("Activate.ps1", expected)
        self.assertNotIn("activate.nu", expected)
        self.assertIn("mission-control-mcp", expected)
        self.assertNotIn("pip", expected)
        self.assertNotIn("wheel", expected)
        self.assertNotIn("unexpected", expected)

    def test_installer_version_is_bound_to_the_temporary_venv(self):
        with tempfile.TemporaryDirectory() as temp:
            venv = Path(temp) / "venv"
            python = venv / "bin/python"
            site_pip = venv / "lib/python3.11/site-packages/pip"
            result = type("CommandResult", (), {
                "returncode": 0,
                "stdout": f"pip 25.3 from {site_pip} (python 3.11)\n",
                "stderr": "",
            })()
            with patch.object(BUNDLE.subprocess, "run", return_value=result):
                BUNDLE.verify_installer_version(python, venv)
            result.stdout = "pip 24.0 from /usr/lib/python3/dist-packages/pip (python 3.11)\n"
            with patch.object(BUNDLE.subprocess, "run", return_value=result):
                with self.assertRaisesRegex(SystemExit, "mcp_actions_bundle_console_script_installer_version_mismatch"):
                    BUNDLE.verify_installer_version(python, venv)


if __name__ == "__main__":
    unittest.main()
