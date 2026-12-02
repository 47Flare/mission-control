from __future__ import annotations

import hashlib
import importlib.util
import base64
import csv
import io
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


def _wheel(root: Path, role: str, payload: bytes | None = None,
           *, extra_entry_point: bool = False,
           extra_requires_dist: str | None = None) -> Path:
    expected = PROMOTER.PREFLIGHT_ARTIFACTS[role]
    dist = f"{expected['name'].replace('-', '_')}-{expected['version']}.dist-info"
    source_name = expected["wheel_prefix"] + "/__init__.py"
    body = payload if payload is not None else f"{role} payload\n".encode()
    entry_lines = []
    for group, values in expected["entry_points"].items():
        if entry_lines:
            entry_lines.append("")
        entry_lines.append(f"[{group}]")
        entry_lines.extend(f"{key} = {value}" for key, value in values.items())
        if extra_entry_point:
            entry_lines.append("unexpected = unexpected.module:main")
    metadata_lines = ["Metadata-Version: 2.1", f"Name: {expected['name']}",
                      f"Version: {expected['version']}",
                      f"Requires-Python: {expected['requires_python']}"]
    metadata_lines.extend(f"Provides-Extra: {extra}"
                          for extra in sorted(expected["provides_extra"]))
    metadata_lines.extend(f"Requires-Dist: {requirement}"
                          for requirement in sorted(expected["requires_dist"]))
    if extra_requires_dist:
        metadata_lines.append(f"Requires-Dist: {extra_requires_dist}")
    members = {
        source_name: body,
        f"{dist}/METADATA": ("\n".join(metadata_lines) + "\n\n").encode(),
        f"{dist}/WHEEL": b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n",
        f"{dist}/entry_points.txt": ("\n".join(entry_lines) + "\n").encode(),
        f"{dist}/top_level.txt": ("\n".join(sorted(expected["top_level"])) + "\n").encode(),
    }
    rows = []
    for name, value in members.items():
        digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(value).digest()).decode().rstrip("=")
        rows.append((name, digest, str(len(value))))
    rows.append((f"{dist}/RECORD", "", ""))
    record = io.StringIO(newline="")
    csv.writer(record, lineterminator="\n").writerows(rows)
    members[f"{dist}/RECORD"] = record.getvalue().encode()
    wheel = root / f"{role}-fixture.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, value in members.items():
            archive.writestr(name, value)
    return wheel


class CoreReleaseLocalPreflightTests(unittest.TestCase):
    def test_exact_overlay_and_wheel_refs_hashes_and_metadata_are_validated_locally(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            core_repo, core_commit = _repo(
                root, "feature/core-candidate", {"core/action.py": b"candidate\n"})
            artifacts = []
            for role in ("mcp", "servers", "sql", "domain"):
                expected = PROMOTER.PREFLIGHT_ARTIFACTS[role]
                body = f"{role} payload\n".encode()
                source_files = {expected["source_prefix"] + "/__init__.py": body}
                source_files.update({name: b"approved non-package source file\n"
                                     for name in expected.get("source_exclusions", set())})
                repo, commit = _repo(root, f"feature/plugin-{role}", source_files)
                wheel = _wheel(root, role)
                digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
                artifacts.append({
                    "path": str(wheel), "sha256": digest,
                    "role": role, "repository": str(repo),
                    "branch": f"feature/plugin-{role}", "commit": commit,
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
            self.assertTrue(all(row["payload_verified"] for row in result["artifacts"]))
            with tarfile.open(output, "r:gz") as archive:
                self.assertEqual(set(archive.getnames()), {"overlay.json", "app/core/action.py"})

    def test_rejects_artifact_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            repo, commit = _repo(root, "feature/plugin", {"plugin.py": b"candidate\n"})
            wheel = _wheel(root, "mcp")
            wheel.write_bytes(b"not-a-wheel")
            manifest = root / "artifacts.json"
            manifest.write_text(json.dumps({"format": 1, "artifacts": [{
                "role": "mcp", "path": str(wheel),
                "sha256": "0" * 64, "repository": str(repo),
                "branch": "feature/plugin", "commit": commit,
            }]}), encoding="utf-8")
            with self.assertRaises(PROMOTER.DeployError) as raised:
                PROMOTER._validate_artifact_manifest(manifest)
            self.assertEqual(str(raised.exception), "artifact_hash_mismatch")

    def test_rejects_wheel_payload_not_matching_pinned_source(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            expected = PROMOTER.PREFLIGHT_ARTIFACTS["mcp"]
            repo, commit = _repo(root, "feature/payload", {
                expected["source_prefix"] + "/__init__.py": b"from-source\n"})
            wheel = _wheel(root, "mcp", b"different-payload\n")
            with self.assertRaises(PROMOTER.DeployError) as raised:
                PROMOTER._verify_wheel(repo, commit, wheel, "mcp")
            self.assertEqual(str(raised.exception), "artifact_payload_source_mismatch")

    def test_rejects_omitted_python_manifest_static_and_template_files(self):
        omitted = {
            "action.py": b"def action(): return True\n",
            "manifest.json": b"{}\n",
            "static/app.js": b"export {};\n",
            "templates/page.html": b"<main>fixture</main>\n",
        }
        for index, (suffix, body) in enumerate(omitted.items()):
            with self.subTest(path=suffix), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                package = PROMOTER.PREFLIGHT_ARTIFACTS["mcp"]["source_prefix"]
                repo, commit = _repo(root, f"feature/omitted-wheel-file-{index}", {
                    package + "/__init__.py": b"mcp payload\n",
                    package + "/" + suffix: body,
                })
                wheel = _wheel(root, "mcp")
                with self.assertRaises(PROMOTER.DeployError) as raised:
                    PROMOTER._verify_wheel(repo, commit, wheel, "mcp")
                self.assertEqual(str(raised.exception), "artifact_payload_source_mismatch")

    def test_rejects_unapproved_entry_point_even_with_valid_record(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            expected = PROMOTER.PREFLIGHT_ARTIFACTS["mcp"]
            repo, commit = _repo(root, "feature/entrypoint", {
                expected["source_prefix"] + "/__init__.py": b"mcp payload\n"})
            wheel = _wheel(root, "mcp", extra_entry_point=True)
            with self.assertRaises(PROMOTER.DeployError) as raised:
                PROMOTER._verify_wheel(repo, commit, wheel, "mcp")
            self.assertEqual(str(raised.exception), "artifact_entry_points_mismatch")

    def test_rejects_unapproved_dependency_even_with_valid_record(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            expected = PROMOTER.PREFLIGHT_ARTIFACTS["mcp"]
            repo, commit = _repo(root, "feature/extra-dependency", {
                expected["source_prefix"] + "/__init__.py": b"mcp payload\n"})
            wheel = _wheel(root, "mcp", extra_requires_dist="unexpected-library==9.9")
            with self.assertRaises(PROMOTER.DeployError) as raised:
                PROMOTER._verify_wheel(repo, commit, wheel, "mcp")
            self.assertEqual(str(raised.exception), "artifact_dependency_metadata_mismatch")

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
