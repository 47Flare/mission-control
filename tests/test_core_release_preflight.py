from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from types import SimpleNamespace
from unittest.mock import patch


MODULE_PATH = Path(__file__).parents[1] / "dev" / "core_release_promote.py"
SPEC = importlib.util.spec_from_file_location("core_release_preflight_test", MODULE_PATH)
PROMOTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROMOTER)


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(("git", "-C", str(repo), *args), text=True).strip()


def _repo(root: Path, branch: str, files: dict[str, bytes]) -> tuple[Path, str]:
    repo = root / (branch.replace("/", "-") + "-repo")
    repo.mkdir()
    subprocess.run(("git", "init", "-q", "-b", branch, str(repo)), check=True)
    _git(repo, "config", "user.name", "Preflight Test")
    _git(repo, "config", "user.email", "preflight@example.invalid")
    for name in files:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"baseline\n")
    subprocess.run(("git", "-C", str(repo), "add", "."), check=True)
    subprocess.run(("git", "-C", str(repo), "commit", "-qm", "baseline"), check=True)
    for name, body in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    subprocess.run(("git", "-C", str(repo), "add", "."), check=True)
    subprocess.run(("git", "-C", str(repo), "commit", "-qm", "fixture"), check=True)
    commit = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", f"refs/remotes/origin/{branch}", commit)
    return repo, commit


class CoreReleaseLocalPreflightTests(unittest.TestCase):
    def test_exact_overlay_and_wheel_refs_hashes_and_metadata_are_validated_locally(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            core_repo, core_commit = _repo(
                root, "feature/core-candidate", {"core/action.py": b"candidate\n"})
            source_files = {f"src/{role}_candidate/__init__.py": f"{role} payload\n".encode()
                            for role in ("mcp", "servers", "sql", "domain")}
            wheel_repo, wheel_commit = _repo(root, "feature/plugin-candidate", source_files)
            artifacts = []
            for role in ("mcp", "servers", "sql", "domain"):
                wheel = root / f"47flare_{role}_candidate-1.2.3-py3-none-any.whl"
                with zipfile.ZipFile(wheel, "w") as archive:
                    archive.writestr(f"47flare_{role}_candidate-1.2.3.dist-info/METADATA",
                                     f"Metadata-Version: 2.1\nName: 47flare-{role}-candidate\nVersion: 1.2.3\n\n")
                    archive.writestr(f"{role}_candidate/__init__.py",
                                     f"{role} payload\n")
                digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
                artifacts.append({
                    "role": role, "name": f"47flare-{role}-candidate", "version": "1.2.3",
                    "path": str(wheel), "sha256": digest,
                    "repository": str(wheel_repo), "branch": "feature/plugin-candidate",
                    "commit": wheel_commit, "payload_mappings": [{
                        "source_prefix": f"src/{role}_candidate",
                        "wheel_prefix": f"{role}_candidate"}],
                })
            manifest = root / "artifacts.json"
            manifest.write_text(json.dumps({"format": 1, "artifacts": artifacts}), encoding="utf-8")
            output = root / "temp" / "overlay.tar.gz"
            result = PROMOTER.preflight_local(
                core_repo, "feature/core-candidate", core_commit, "atlas-core-test-1234567",
                ["core/action.py"], manifest, output)
            self.assertEqual(result["status"], "local_preflight_ok")
            self.assertFalse(result["transfer_performed"])
            self.assertFalse(result["remote_staging_performed"])
            self.assertEqual({row["role"] for row in result["artifacts"]},
                             {"mcp", "servers", "sql", "domain"})
            self.assertTrue(all(row["commit"] == wheel_commit for row in result["artifacts"]))
            self.assertTrue(all(row["payload_verified"] for row in result["artifacts"]))
            with tarfile.open(output, "r:gz") as archive:
                self.assertEqual(set(archive.getnames()), {"overlay.json", "app/core/action.py"})

    def test_rejects_artifact_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            repo, commit = _repo(root, "feature/plugin", {"plugin.py": b"candidate\n"})
            wheel = root / "candidate.whl"
            wheel.write_bytes(b"not-a-wheel")
            manifest = root / "artifacts.json"
            manifest.write_text(json.dumps({"format": 1, "artifacts": [{
                "role": "mcp", "name": "plugin", "version": "1.0.0", "path": str(wheel),
                "sha256": "0" * 64, "repository": str(repo),
                "branch": "feature/plugin", "commit": commit,
                "payload_mappings": [{"source_prefix": "plugin.py", "wheel_prefix": ""}],
            }]}), encoding="utf-8")
            with self.assertRaises(PROMOTER.DeployError) as raised:
                PROMOTER._validate_artifact_manifest(manifest)
            self.assertEqual(str(raised.exception), "artifact_hash_mismatch")

    def test_rejects_wheel_payload_not_matching_pinned_source(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            repo, commit = _repo(root, "feature/payload", {
                "src/demo/__init__.py": b"from-source\n"})
            wheel = root / "demo-1.0.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("demo/__init__.py", "different-payload\n")
                archive.writestr("demo-1.0.0.dist-info/RECORD", "")
            with self.assertRaises(PROMOTER.DeployError) as raised:
                PROMOTER._verify_wheel_payload(
                    repo, commit, wheel,
                    [{"source_prefix": "src/demo", "wheel_prefix": "demo"}])
            self.assertEqual(str(raised.exception), "artifact_payload_source_mismatch")

    def test_core_preflight_rejects_non_core_overlay_paths(self):
        with self.assertRaises(PROMOTER.DeployError) as raised:
            PROMOTER.preflight_local(
                Path("unused"), "feature/core", "a" * 40, "atlas-core-test-1234567",
                ["tests/test_x.py"], Path("unused.json"), Path("unused.tar.gz"))
        self.assertEqual(str(raised.exception), "core_preflight_overlay_scope_invalid")


class CoreReleaseHostPreflightTests(unittest.TestCase):
    def test_host_preflight_only_probes_existing_locks_and_creates_no_files(self):
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            root = base / "root"
            instance = root / "instance"
            releases = root / "releases"
            backups = root / "private-backups"
            venv = root / "venv"
            for path in (root, instance, releases, backups, venv,
                         releases / "active"):
                path.mkdir(parents=True, exist_ok=True)
            (instance / "core.sqlite3").write_bytes(b"x" * 4096)
            (instance / "core.sqlite3-wal").write_bytes(b"w" * 8192)
            current = root / "current"
            before = {str(path.relative_to(root)) for path in root.rglob("*")}
            fake_stat = SimpleNamespace(st_uid=0, st_mode=0o40700)
            original_resolve = Path.resolve
            original_stat = Path.stat

            def no_symlinks_except_current(path):
                return path == current

            def resolve(path, strict=False):
                if path == current:
                    return releases / "active"
                return original_resolve(path, strict=strict)

            def path_stat(path, *args, **kwargs):
                if path == backups:
                    return fake_stat
                return original_stat(path, *args, **kwargs)

            locks = []

            def lock_probe(path, *, create, blocking=False):
                locks.append((path, create, blocking))
                return __import__("contextlib").nullcontext()

            with patch.object(PROMOTER, "ROOT", root), \
                 patch.object(PROMOTER, "INSTANCE", instance), \
                 patch.object(PROMOTER, "RELEASES", releases), \
                 patch.object(PROMOTER, "PRIVATE_BACKUPS", backups), \
                 patch.object(PROMOTER, "VENV", venv), \
                 patch.object(PROMOTER, "DEPLOY_LOCK", root / "deploy.lock"), \
                 patch.object(PROMOTER, "OPERATIONS_LOCK", instance / "operations.lock"), \
                 patch.object(PROMOTER.os, "geteuid", return_value=0, create=True), \
                 patch.object(PROMOTER.Path, "is_symlink", no_symlinks_except_current), \
                 patch.object(PROMOTER.Path, "resolve", resolve), \
                 patch.object(PROMOTER.Path, "stat", path_stat), \
                 patch.object(PROMOTER, "_file_lock", lock_probe), \
                 patch.object(PROMOTER.shutil, "disk_usage", return_value=SimpleNamespace(free=64 * 1024 * 1024)), \
                 patch.object(PROMOTER, "_run", return_value="active"), \
                 patch.object(PROMOTER, "_healthy", return_value=True), \
                 patch.object(PROMOTER, "_plugin_snapshot", return_value={"plugins": (("p", "1", True, True),), "composition": "c"}):
                result = PROMOTER.preflight_host("active", "atlas-core-test-1234567")

            after = {str(path.relative_to(root)) for path in root.rglob("*")}
            self.assertEqual(result["status"], "host_preflight_ok")
            self.assertTrue(result["rollback_target_available"])
            self.assertEqual(result["backup_required_bytes_estimate"],
                             4096 + 8192 + 8 * 1024 * 1024)
            self.assertFalse(result["writes_performed"])
            self.assertFalse(result["backup_created"])
            self.assertFalse(result["staging_created"])
            self.assertFalse(result["transfer_performed"])
            self.assertEqual(before, after)
            self.assertEqual(len(locks), 2)
            self.assertTrue(all(create is False and blocking is False for _, create, blocking in locks))


if __name__ == "__main__":
    unittest.main()
