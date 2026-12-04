from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile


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


if __name__ == "__main__":
    unittest.main()
