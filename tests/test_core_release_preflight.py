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

POLICY_ACTION_IDS = (
    "servers-manager.hosting.associate_account",
    "servers-manager.site.associate_account",
    "sql-manager.database.associate",
    "domain-watcher.domain.associate_account",
)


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
    @staticmethod
    def _policy_config(rows):
        plugins = []
        for item in rows:
            plugin, action_id = item["action_id"].split(".", 1)[0], item["action_id"]
            plugins.append({"name": plugin, "resource_authorization_policies": [{
                "operations": {"admin": {
                    "assistant_action_versions": {action_id: item["version"]},
                    "assistant_action_policy_revisions": {action_id: item["revision"]},
                    "assistant_action_target_bindings": {action_id: {}}}}}]})
        return json.dumps({"format": 1, "plugins": plugins}, sort_keys=True).encode()

    def test_policy_apply_uses_fixed_recomposition_and_returns_only_safe_fields(self):
        class FakeWriter:
            def __init__(self, current_raw, candidate_raw):
                self.current_raw = current_raw
                self.candidate_raw = candidate_raw

            def host_config_owner_ids(self):
                return (995, 994)

            def _read_config(self, path, *, expected_owner_uid=None, expected_owner_gid=None):
                return self.current_raw, SimpleNamespace(
                    st_uid=expected_owner_uid, st_gid=expected_owner_gid,
                    st_mode=0o100600)

            def prepare_candidate(self, raw):
                return self.candidate_raw, (
                    *POLICY_ACTION_IDS,)

            def apply_config(self, *args, **kwargs):
                self.locks_held = kwargs["locks_held"]
                self.owner_ids = (kwargs["expected_owner_uid"],
                                  kwargs["expected_owner_gid"])
                self.expected = kwargs["expected_candidate_sha256"]
                self.expected_current = args[5]
                self.order.append("apply")
                return {"status": "applied", "config_sha256": self.expected,
                        "backup_sha256": self.expected_current, "backup_id": "backup-safe",
                        "actions": sorted(POLICY_ACTION_IDS)}

            def rollback_config(self, *args, **kwargs):
                self.order.append("rollback")
                return {"status": "rolled_back"}

        rows = [
            {"action_id": "servers-manager.hosting.associate_account", "version": "1.0.0", "revision": "r1"},
            {"action_id": "servers-manager.site.associate_account", "version": "1.0.0", "revision": "r2"},
            {"action_id": "sql-manager.database.associate", "version": "1.0.0", "revision": "r3"},
            {"action_id": "domain-watcher.domain.associate_account", "version": "1.0.0", "revision": "r4"},
        ]
        current_raw = self._policy_config([])
        candidate_raw = self._policy_config(rows)
        fake_writer = FakeWriter(current_raw, candidate_raw)
        fake_writer.order = []
        plugin_snapshot = {"plugins": tuple(
            (name, version, True, True)
            for name, version in PROMOTER.EXPECTED_POLICY_PLUGIN_VERSIONS.items()),
            "composition": "c"}
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            releases = root / "releases"
            (releases / "active-release").mkdir(parents=True)
            current = root / "current"
            original_resolve, original_is_symlink = Path.resolve, Path.is_symlink

            def resolve(path, strict=False):
                if path == current:
                    return releases / "active-release"
                return original_resolve(path, strict=strict)

            def is_symlink(path):
                if path == current:
                    return True
                return original_is_symlink(path)

            with patch.object(PROMOTER, "ROOT", root), \
                 patch.object(PROMOTER, "RELEASES", releases), \
                 patch.object(Path, "resolve", resolve), \
                 patch.object(Path, "is_symlink", is_symlink), \
                 patch.object(PROMOTER.os, "geteuid", return_value=0, create=True), \
             patch.object(PROMOTER, "_policy_writer", return_value=fake_writer), \
             patch.object(PROMOTER, "_services_active", return_value=True), \
             patch.object(PROMOTER, "_healthy", return_value=True), \
             patch.object(PROMOTER, "_plugin_snapshot", return_value=plugin_snapshot), \
                 patch.object(PROMOTER, "_file_lock", side_effect=lambda *a, **k: __import__("contextlib").nullcontext()), \
                 patch.object(PROMOTER, "_policy_recompose", side_effect=lambda baseline, **kwargs: fake_writer.order.append("recompose") or True):
                result = PROMOTER.policy_apply(
                    "active-release", hashlib.sha256(current_raw).hexdigest(),
                    hashlib.sha256(candidate_raw).hexdigest())
        self.assertEqual(result["status"], "applied")
        self.assertTrue(fake_writer.locks_held)
        self.assertEqual(fake_writer.owner_ids, (995, 994))
        self.assertEqual(fake_writer.expected, hashlib.sha256(candidate_raw).hexdigest())
        self.assertEqual(fake_writer.order, ["apply", "recompose"])
        self.assertNotIn("command_id", result)
        self.assertNotIn("binding_digest", result)

    def test_policy_apply_fails_closed_when_recomposition_fails(self):
        class FakeWriter:
            def __init__(self, current_raw, candidate_raw):
                self.current_raw = current_raw
                self.candidate_raw = candidate_raw

            def host_config_owner_ids(self):
                return (995, 994)

            def _read_config(self, path, *, expected_owner_uid=None, expected_owner_gid=None):
                return self.current_raw, SimpleNamespace(
                    st_uid=expected_owner_uid, st_gid=expected_owner_gid,
                    st_mode=0o100600)

            def prepare_candidate(self, raw):
                return self.candidate_raw, tuple(sorted(POLICY_ACTION_IDS))

            def apply_config(self, *args, **kwargs):
                self.order.append("apply")
                return {"status": "applied", "config_sha256": self.candidate_sha,
                        "backup_sha256": self.current_sha, "backup_id": "backup-safe",
                        "actions": sorted(POLICY_ACTION_IDS)}

            def rollback_config(self, *args, **kwargs):
                self.order.append("rollback")
                return {"status": "rolled_back"}

        rows = [
            {"action_id": action_id, "version": "1.0.0", "revision": "r" + str(index)}
            for index, action_id in enumerate(sorted(POLICY_ACTION_IDS), 1)]
        current_raw = self._policy_config([])
        candidate_raw = self._policy_config(rows)
        fake_writer = FakeWriter(current_raw, candidate_raw)
        fake_writer.current_sha = hashlib.sha256(current_raw).hexdigest()
        fake_writer.candidate_sha = hashlib.sha256(candidate_raw).hexdigest()
        fake_writer.order = []
        plugin_snapshot = {"plugins": tuple(
            (name, version, True, True)
            for name, version in PROMOTER.EXPECTED_POLICY_PLUGIN_VERSIONS.items()),
            "composition": "c"}

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            releases = root / "releases"
            (releases / "active-release").mkdir(parents=True)
            current = root / "current"
            original_resolve, original_is_symlink = Path.resolve, Path.is_symlink

            def resolve(path, strict=False):
                if path == current:
                    return releases / "active-release"
                return original_resolve(path, strict=strict)

            def is_symlink(path):
                if path == current:
                    return True
                return original_is_symlink(path)

            with patch.object(PROMOTER, "ROOT", root), \
                 patch.object(PROMOTER, "RELEASES", releases), \
                 patch.object(Path, "resolve", resolve), \
                 patch.object(Path, "is_symlink", is_symlink), \
                 patch.object(PROMOTER.os, "geteuid", return_value=0, create=True), \
             patch.object(PROMOTER, "_services_active", return_value=True), \
             patch.object(PROMOTER, "_healthy", return_value=True), \
             patch.object(PROMOTER, "_plugin_snapshot", return_value=plugin_snapshot), \
                 patch.object(PROMOTER, "_file_lock", side_effect=lambda *a, **k: __import__("contextlib").nullcontext()), \
                 patch.object(PROMOTER, "_policy_writer", return_value=fake_writer), \
             patch.object(PROMOTER, "_policy_recompose", side_effect=[False, True]), \
             patch.object(PROMOTER, "_audit", return_value=False):
                with self.assertRaises(PROMOTER.DeployError) as raised:
                    PROMOTER.policy_apply("active-release", fake_writer.current_sha,
                                          fake_writer.candidate_sha)
        self.assertEqual(str(raised.exception), "assistant_action_policy_recompose_failed_rolled_back")
        self.assertEqual(fake_writer.order, ["apply", "rollback"])

    def test_policy_rollback_recomposes_even_when_config_was_already_restored(self):
        backup_raw = self._policy_config([])
        backup_sha = hashlib.sha256(backup_raw).hexdigest()

        class FakeWriter:
            def host_config_owner_ids(self):
                return (995, 994)

            def _read_config(self, path, *, expected_owner_uid=None, expected_owner_gid=None):
                return backup_raw, SimpleNamespace(
                    st_uid=expected_owner_uid, st_gid=expected_owner_gid,
                    st_mode=0o100600)

            def _backup_manifest(self, root, backup_id, *, uid=None, gid=None,
                                 directory_uid=None, directory_gid=None):
                return ({"backup_file": "plugins.json"}, backup_raw)

            def rollback_config(self, *args, **kwargs):
                self.called = True
                self.owner_ids = (kwargs["expected_owner_uid"],
                                  kwargs["expected_owner_gid"])
                return {"status": "already_rolled_back", "config_sha256": backup_sha}

        writer = FakeWriter()
        writer.called = False
        recompositions = []
        with patch.object(PROMOTER.os, "geteuid", return_value=0, create=True), \
             patch.object(PROMOTER, "_policy_writer", return_value=writer), \
             patch.object(PROMOTER, "_policy_rollback_precondition",
                          return_value={"plugins": None, "composition": None}), \
             patch.object(PROMOTER, "_file_lock",
                          side_effect=lambda *a, **k: __import__("contextlib").nullcontext()), \
             patch.object(PROMOTER, "_policy_recompose",
                          side_effect=lambda baseline, **kwargs:
                          recompositions.append((baseline, kwargs)) or True):
            result = PROMOTER.policy_rollback(
                "active-release", "assistant-action-policies-20261202T102914Z-0123456789ab",
                backup_sha, backup_sha)
        self.assertTrue(writer.called)
        self.assertEqual(writer.owner_ids, (995, 994))
        self.assertEqual(result["status"], "already_rolled_back")
        self.assertEqual(len(recompositions), 1)
        self.assertEqual(recompositions[0][1]["expected_config_sha256"], backup_sha)

    def test_failed_policy_rollback_does_not_reactivate_current_configuration(self):
        backup_raw = self._policy_config([])
        current_raw = self._policy_config([{
            "action_id": "servers-manager.site.associate_account",
            "version": "1.0.0", "revision": "policy-v1"}])
        backup_sha = hashlib.sha256(backup_raw).hexdigest()
        current_sha = hashlib.sha256(current_raw).hexdigest()

        class FakeWriter:
            def host_config_owner_ids(self):
                return (995, 994)

            def _read_config(self, path, *, expected_owner_uid=None, expected_owner_gid=None):
                return current_raw, SimpleNamespace(
                    st_uid=expected_owner_uid, st_gid=expected_owner_gid,
                    st_mode=0o100600)

            def _backup_manifest(self, root, backup_id, *, uid=None, gid=None,
                                 directory_uid=None, directory_gid=None):
                return ({"backup_file": "plugins.json"}, backup_raw)

            def rollback_config(self, *args, **kwargs):
                return {"status": "rolled_back", "config_sha256": backup_sha}

            def apply_config(self, *args, **kwargs):
                raise AssertionError("rollback recovery must not reactivate candidate config")

        with patch.object(PROMOTER.os, "geteuid", return_value=0, create=True), \
             patch.object(PROMOTER, "_policy_writer", return_value=FakeWriter()), \
             patch.object(PROMOTER, "_policy_rollback_precondition",
                          return_value={"plugins": None, "composition": None}), \
             patch.object(PROMOTER, "_file_lock",
                          side_effect=lambda *a, **k: __import__("contextlib").nullcontext()), \
             patch.object(PROMOTER, "_policy_recompose", return_value=False), \
             patch.object(PROMOTER, "_stop_services_fail_closed", return_value=True), \
             patch.object(PROMOTER, "_audit", return_value=True):
            with self.assertRaisesRegex(
                    PROMOTER.DeployError,
                    "assistant_action_policy_rollback_failed_services_stopped"):
                PROMOTER.policy_rollback(
                    "active-release", "assistant-action-policies-20261202T102914Z-0123456789ab",
                    current_sha, backup_sha)

    def test_recovery_clears_only_promoter_service_start_limits_before_restart(self):
        calls = []

        def run(*args, **kwargs):
            calls.append(args)
            return "ok"

        stop_calls = []
        with patch.object(PROMOTER, "_run", side_effect=run), \
             patch.object(PROMOTER.subprocess, "run",
                          side_effect=lambda args, **kwargs:
                          stop_calls.append(tuple(args)) or SimpleNamespace(returncode=0)), \
             patch.object(PROMOTER, "_promotion_healthy", return_value=True):
            self.assertTrue(PROMOTER._recover_services(123.0))
        reset_calls = [call for call in calls if call[:2] == ("systemctl", "reset-failed")]
        self.assertEqual(reset_calls, [("systemctl", "reset-failed", *PROMOTER.SERVICES)])
        starts = [call[2] for call in calls if call[:2] == ("systemctl", "start")]
        self.assertEqual(starts, list(PROMOTER.SERVICES))
        self.assertEqual(stop_calls, [
            ("systemctl", "stop", service) for service in reversed(PROMOTER.SERVICES)])

    def test_recovery_contains_stop_timeout_without_escaping(self):
        with patch.object(PROMOTER.subprocess, "run",
                          side_effect=PROMOTER.subprocess.TimeoutExpired("systemctl", 30)):
            self.assertFalse(PROMOTER._recover_services(123.0))

    def test_policy_runtime_snapshot_requires_exact_loaded_ids_versions_and_revisions(self):
        expected = [
            {"action_id": "servers-manager.site.associate_account", "version": "1.0.0",
             "revision": "policy-v1"}
        ]
        good = {"config_sha256": "a" * 64, "actions": expected,
                "generated_at": 100.0, "pid": 101}
        worker = {**good, "role": "worker", "pid": 202}
        with patch.object(PROMOTER, "_read_policy_runtime_snapshot", side_effect=[good, worker]), \
             patch.object(PROMOTER, "_run", side_effect=["101", "202"]):
            self.assertTrue(PROMOTER._policy_runtime_snapshot_matches("a" * 64, expected))
        stale = {**good, "actions": [{**expected[0], "revision": "policy-old"}]}
        with patch.object(PROMOTER, "_read_policy_runtime_snapshot",
                          side_effect=[stale, {**worker, "actions": stale["actions"]}]), \
             patch.object(PROMOTER, "_run", side_effect=["101", "202"]):
            self.assertFalse(PROMOTER._policy_runtime_snapshot_matches("a" * 64, expected))

    def test_policy_plan_requires_exact_owner_plugin_versions(self):
        rows = tuple((name, version, True, True)
                     for name, version in PROMOTER.EXPECTED_POLICY_PLUGIN_VERSIONS.items())
        PROMOTER._require_policy_plugin_versions({"plugins": rows})
        stale = tuple((name, "0.0.0" if name == "sql-manager" else version, True, True)
                      for name, version in PROMOTER.EXPECTED_POLICY_PLUGIN_VERSIONS.items())
        with self.assertRaisesRegex(PROMOTER.DeployError,
                                    "assistant_action_policy_plugin_versions_mismatch"):
            PROMOTER._require_policy_plugin_versions({"plugins": stale})

    def test_rollback_precondition_allows_unhealthy_composition_for_recovery(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            releases = root / "releases"
            active = releases / "active-release"
            active.mkdir(parents=True)
            current = root / "current"
            with patch.object(PROMOTER, "ROOT", root), \
                 patch.object(PROMOTER, "RELEASES", releases), \
                 patch.object(PROMOTER.Path, "is_symlink", return_value=True), \
                 patch.object(PROMOTER.Path, "resolve", return_value=active), \
                 patch.object(PROMOTER, "_plugin_snapshot",
                              side_effect=PROMOTER.DeployError("composition_unavailable")), \
                 patch.object(PROMOTER, "_services_active", side_effect=AssertionError("health gate")), \
                 patch.object(PROMOTER, "_healthy", side_effect=AssertionError("health gate")):
                result = PROMOTER._policy_rollback_precondition("active-release")
        self.assertEqual(result, {"plugins": None, "composition": None})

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
