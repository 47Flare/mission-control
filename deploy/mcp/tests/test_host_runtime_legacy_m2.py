"""Conservative live verification for the observed M2 rollback predecessor."""
import csv
import io
import os
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from deploy.mcp import host_runtime
from deploy.mcp.host_runtime import OperationError


@unittest.skipUnless(os.name == "posix", "legacy runtime permissions require POSIX")
class LegacyM2VerificationTests(unittest.TestCase):
    release_id = "mcp-bde35ee"

    def fixture(self, root: Path):
        releases = root / "mcp/releases"
        release = releases / self.release_id
        release.mkdir(parents=True)
        (release / "wheelhouse").mkdir()
        site = release / "venv/lib/python3.11/site-packages"
        site.mkdir(parents=True)
        source = b"def main():\n    return 0\n"
        metadata = b"Metadata-Version: 2.1\nName: 47flare-mission-control-mcp\nVersion: 0.2.0\n\n"
        entry_points = (
            b"[console_scripts]\n"
            b"mission-control-mcp = mission_control_mcp.server:main\n"
            b"mission-control-mcp-check = mission_control_mcp.server:check_main\n"
            b"mission-control-mcp-healthcheck = mission_control_mcp.healthcheck:main\n"
        )
        wrappers = {
            "mission-control-mcp": b"#!/usr/bin/python3\n# legacy entrypoint main\n",
            "mission-control-mcp-check": b"#!/usr/bin/python3\n# legacy entrypoint check\n",
            "mission-control-mcp-healthcheck": b"#!/usr/bin/python3\n# legacy entrypoint healthcheck\n",
        }
        wheel_name = "47flare_mission_control_mcp-0.2.0-py3-none-any.whl"
        wheel_bytes = io.BytesIO()
        with zipfile.ZipFile(wheel_bytes, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("mission_control_mcp/server.py", source)
            archive.writestr("47flare_mission_control_mcp-0.2.0.dist-info/METADATA", metadata)
            archive.writestr("47flare_mission_control_mcp-0.2.0.dist-info/entry_points.txt", entry_points)
        wheel_data = wheel_bytes.getvalue()
        wheel_sha = host_runtime._sha(wheel_data)
        (release / "wheelhouse" / wheel_name).write_bytes(wheel_data)
        lock_data = ("47flare-mission-control-mcp==0.2.0 --hash=sha256:" + wheel_sha + "\n").encode()
        (release / "requirements.lock").write_bytes(lock_data)
        installed_source = site / "mission_control_mcp/server.py"
        installed_source.parent.mkdir()
        installed_source.write_bytes(source)
        wrapper_path = release / "venv/bin"
        wrapper_path.mkdir(parents=True)
        for name, wrapper in wrappers.items():
            path = wrapper_path / name
            path.write_bytes(wrapper)
            path.chmod(0o755)
        dist = site / "47flare_mission_control_mcp-0.2.0.dist-info"
        dist.mkdir()
        (dist / "METADATA").write_bytes(metadata)
        (dist / "entry_points.txt").write_bytes(entry_points)
        record = dist / "RECORD"
        rows = [
            ["mission_control_mcp/server.py", host_runtime._record_digest(source), str(len(source))],
            ["47flare_mission_control_mcp-0.2.0.dist-info/METADATA",
             host_runtime._record_digest(metadata), str(len(metadata))],
            ["47flare_mission_control_mcp-0.2.0.dist-info/entry_points.txt",
             host_runtime._record_digest(entry_points), str(len(entry_points))],
            *[["../../../bin/" + name, host_runtime._record_digest(wrapper), str(len(wrapper))]
              for name, wrapper in wrappers.items()],
            ["47flare_mission_control_mcp-0.2.0.dist-info/RECORD", "", ""],
        ]
        with record.open("w", encoding="utf-8", newline="") as stream:
            csv.writer(stream, lineterminator="\n").writerows(rows)
        unit = root / "47flare-mission-control-mcp.service"
        unit.write_bytes(b"[Service]\nUser=flarecore\n")
        unit.chmod(0o644)
        current = root / "mcp/current"
        current.symlink_to(release, target_is_directory=True)
        pins = {
            "source_commit": "b" * 40,
            "wheel_sha256": wheel_sha,
            "requirements_lock_sha256": host_runtime._sha(lock_data),
            "service_unit_sha256": host_runtime._sha(unit.read_bytes()),
            "source_members": {"mission_control_mcp/server.py": host_runtime._sha(source)},
            "console_scripts": {name: host_runtime._sha(wrapper)
                                for name, wrapper in wrappers.items()},
        }
        return release, releases, current, unit, pins, installed_source

    def test_live_m2_verifies_without_creating_a_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, releases, current, unit, pins, _ = self.fixture(root)
            releases.chmod(0o711)
            with patch.object(host_runtime, "MCP_ROOT", current.parent), \
                    patch.object(host_runtime, "RELEASES", releases), \
                    patch.object(host_runtime, "MCP_UNIT", unit), \
                    patch.dict(host_runtime.LEGACY_MCP_PREDECESSORS,
                               {self.release_id: pins}, clear=True), \
                    patch("deploy.mcp.host_runtime._require_root"), \
                    patch("deploy.mcp.host_runtime._shared_existing_lock"), \
                    patch("deploy.mcp.host_runtime._verify_effective_systemd_unit"), \
                    patch("deploy.mcp.host_runtime._verify_service_state"):
                result = host_runtime.verify_legacy_m2()
            self.assertEqual(result["status"], "legacy_live_check")
            self.assertFalse(result["receipt_present"])
            self.assertFalse(result["archive_hash_attested"])
            self.assertFalse((release / host_runtime.RECEIPT_NAME).exists())
            self.assertEqual(result["locked_wheels_verified"], 1)
            self.assertEqual(result["console_scripts_verified"], 3)

    def test_live_m2_rejects_installed_source_tampering(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, releases, current, unit, pins, installed = self.fixture(root)
            releases.chmod(0o711)
            installed.write_bytes(b"tampered\n")
            with patch.object(host_runtime, "MCP_ROOT", current.parent), \
                    patch.object(host_runtime, "RELEASES", releases), \
                    patch.object(host_runtime, "MCP_UNIT", unit), \
                    patch.dict(host_runtime.LEGACY_MCP_PREDECESSORS,
                               {self.release_id: pins}, clear=True), \
                    patch("deploy.mcp.host_runtime._require_root"), \
                    patch("deploy.mcp.host_runtime._shared_existing_lock"), \
                    patch("deploy.mcp.host_runtime._verify_effective_systemd_unit"), \
                    patch("deploy.mcp.host_runtime._verify_service_state"):
                with self.assertRaisesRegex(OperationError, "mcp_legacy_installed_source_mismatch"):
                    host_runtime.verify_legacy_m2()

    def test_live_m2_rejects_receipt_forging_or_retroactive_claim(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, releases, current, unit, pins, _ = self.fixture(root)
            releases.chmod(0o711)
            (release / host_runtime.RECEIPT_NAME).write_text("{}", encoding="utf-8")
            with patch.object(host_runtime, "MCP_ROOT", current.parent), \
                    patch.object(host_runtime, "RELEASES", releases), \
                    patch.object(host_runtime, "MCP_UNIT", unit), \
                    patch.dict(host_runtime.LEGACY_MCP_PREDECESSORS,
                               {self.release_id: pins}, clear=True), \
                    patch("deploy.mcp.host_runtime._require_root"), \
                    patch("deploy.mcp.host_runtime._shared_existing_lock"):
                with self.assertRaisesRegex(OperationError, "mcp_legacy_receipt_unexpected"):
                    host_runtime.verify_legacy_m2()

    def test_no_journal_recovery_verifies_existing_m2_not_empty_baseline(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            release, releases, current, unit, pins, _ = self.fixture(root)
            releases.chmod(0o711)
            with patch.object(host_runtime, "MCP_ROOT", current.parent), \
                    patch.object(host_runtime, "RELEASES", releases), \
                    patch.object(host_runtime, "MCP_UNIT", unit), \
                    patch.dict(host_runtime.LEGACY_MCP_PREDECESSORS,
                               {self.release_id: pins}, clear=True), \
                    patch("deploy.mcp.host_runtime._require_root"), \
                    patch("deploy.mcp.host_runtime._shared_existing_lock"), \
                    patch("deploy.mcp.host_runtime._verify_effective_systemd_unit"), \
                    patch("deploy.mcp.host_runtime._verify_service_state"):
                result = host_runtime.verify_no_journal_predecessor()
            self.assertEqual(result["status"], "legacy_live_check")
            self.assertEqual(result["release"], self.release_id)
            self.assertFalse(result["receipt_present"])

    def test_no_journal_recovery_rejects_pending_transition(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            releases.mkdir(parents=True)
            with patch.object(host_runtime, "MCP_ROOT", mcp_root), \
                    patch.object(host_runtime, "RELEASES", releases), \
                    patch("deploy.mcp.host_runtime._require_root"), \
                    patch("deploy.mcp.host_runtime._shared_existing_lock"):
                (mcp_root / ".current-rollback").symlink_to(
                    releases / self.release_id, target_is_directory=True)
                with self.assertRaisesRegex(OperationError, "mcp_recovery_transition_present"):
                    host_runtime.verify_no_journal_predecessor()

    def test_no_journal_recovery_rejects_orphaned_candidate_release(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mcp_root = root / "mcp"
            releases = mcp_root / "releases"
            releases.mkdir(parents=True)
            candidate = releases / "mcp-07b618f"
            candidate.mkdir()
            with patch.object(host_runtime, "MCP_ROOT", mcp_root), \
                    patch.object(host_runtime, "RELEASES", releases), \
                    patch.object(host_runtime, "STAGING", root / "missing-staging"), \
                    patch("deploy.mcp.host_runtime._require_root"), \
                    patch("deploy.mcp.host_runtime._shared_existing_lock"):
                with self.assertRaisesRegex(OperationError,
                                            "mcp_recovery_candidate_without_journal"):
                    host_runtime.verify_no_journal_predecessor()


class LegacyM2AllowlistTests(unittest.TestCase):
    def test_observed_live_entrypoint_inventory_is_complete_and_pinned(self):
        approved = host_runtime.LEGACY_MCP_PREDECESSORS["mcp-bde35ee"]["console_scripts"]
        self.assertEqual(approved, {
            "mission-control-mcp": "eaf590db75d78134e75672ca5c1e726645076d6121cac3f086ed8f62a1dfb356",
            "mission-control-mcp-check": "6582706486539370613988747324826d5377d1e80c6ee1cd702b90e63a5119d6",
            "mission-control-mcp-healthcheck": "8ecb70ff20dfcef3a45905b4a911bd8fe50b989be2fb34c4dd46f3afb0948f9b",
        })


if __name__ == "__main__":
    unittest.main()
