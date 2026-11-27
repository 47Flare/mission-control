import base64
import csv
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

from core.plugin_artifact_executor import (
    ArtifactApproval,
    ArtifactLifecycleError,
    PluginArtifactExecutor,
    _verify_wheel,
)
from core.plugin_lifecycle import (
    ApprovedArtifact as CoreApprovedArtifact,
    InstalledArtifact,
    PluginLifecycleService,
    SQLitePluginLifecycleStore,
)
from core.plugin_artifact_worker import OfflineEnvironmentInstaller, _verify_support_wheel


@dataclass(frozen=True)
class Dependency:
    plugin_id: str
    version: str


@dataclass(frozen=True)
class Approved:
    artifact_id: str
    plugin_id: str
    version: str
    core_api_min: str
    core_api_max: str
    sha256: str
    distribution_name: str
    module_name: str
    entry_point_name: str
    manifest_path: str
    source_key: str
    dependencies: tuple
    entry_point: str
    predecessor_artifact_id: str | None = None


@dataclass
class Operation:
    operation_id: str
    plugin_id: str
    action: str
    state: str
    expected_revision: int
    revision: int
    target_artifact_id: str | None
    source_artifact_id: str | None
    artifact_sha256: str | None = None
    artifact_version: str | None = None
    artifact_metadata_json: str | None = None
    result_artifact_id: str | None = None
    error_code: str | None = None


class MemoryLifecycleStore:
    def __init__(self):
        self.rows = []

    def add(self, operation):
        self.rows.append(operation)

    def claim_next(self, *, worker_id):
        for row in self.rows:
            if row.state == "queued":
                row.state = "claimed"
                row.revision += 1
                return row
        return None

    def get(self, operation_id):
        return next((row for row in self.rows if row.operation_id == operation_id), None)

    def transition(self, operation_id, *, expected_state, expected_revision,
                   new_state, error_code=None, result_artifact_id=None):
        row = self.get(operation_id)
        if row.state != expected_state or row.revision != expected_revision:
            raise RuntimeError("stale CAS")
        allowed = {
            "claimed": {"staging", "failed", "recovery_required"},
            "staging": {"staged", "failed", "recovery_required"},
            "staged": {"promoting", "failed", "recovery_required"},
            "promoting": {"promoted", "failed", "recovery_required"},
            "promoted": {"composing", "failed", "recovery_required"},
            "composing": {"succeeded", "failed", "recovery_required"},
            "recovery_required": set(),
        }
        if new_state not in allowed.get(row.state, set()):
            raise RuntimeError("invalid transition")
        row.state = new_state
        row.revision += 1
        row.error_code = error_code
        row.result_artifact_id = result_artifact_id
        return row


class FakeEnvironmentInstaller:
    def __init__(self, root):
        self.root = Path(root)

    def install(self, registration, staged_wheel, operation_id):
        slot = (self.root / "venv-slots" / registration.approved.plugin_id /
                f"{registration.approved.version}-{registration.approved.artifact_id}")
        slot.mkdir(parents=True, exist_ok=True)
        return slot.relative_to(self.root).as_posix()

    def verify_slot(self, registration, slot):
        return slot.is_dir()

    def recoverable(self, *, limit=100):
        return tuple(row for row in self.rows if row.state not in {"succeeded", "failed"})[:limit]

    def claim_recovery(self, operation_id, *, worker_id, expected_revision):
        row = self.get(operation_id)
        if row.state != "recovery_required" or row.revision != expected_revision:
            raise RuntimeError("stale recovery claim")
        row.state = "claimed"
        row.revision += 1
        return row


def make_wheel(root: Path, *, version: str, artifact_id: str,
               predecessor: str | None = None, extra: dict[str, bytes] | None = None,
               corrupt_record: bool = False) -> tuple[Path, str]:
    wheel_name = f"demo_plugin-{version}-py3-none-any.whl"
    path = root / wheel_name
    dist_info = f"demo_plugin-{version}.dist-info"
    manifest = {
        "name": "demo",
        "version": version,
        "entrypoint": "demo_plugin:create_plugin",
        "api_min": "1.1.0",
        "api_max": "1.1.0",
        "dependencies": [],
    }
    files = {
        "demo_plugin/__init__.py": b"def create_plugin():\n    return object()\n",
        "demo_plugin/manifest.json": json.dumps(manifest, sort_keys=True).encode(),
        f"{dist_info}/METADATA": (f"Metadata-Version: 2.1\nName: demo-plugin\nVersion: {version}\n\n").encode(),
        f"{dist_info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: g62-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n",
        f"{dist_info}/entry_points.txt": b"[47flare.core.plugins]\ndemo = demo_plugin:create_plugin\n",
    }
    files.update(extra or {})
    record_stream = io.StringIO(newline="")
    writer = csv.writer(record_stream, lineterminator="\n")
    for name, data in sorted(files.items()):
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        if corrupt_record and name == "demo_plugin/__init__.py":
            digest = "A" * len(digest)
        writer.writerow((name, f"sha256={digest}", len(data)))
    record_path = f"{dist_info}/RECORD"
    writer.writerow((record_path, "", ""))
    files[record_path] = record_stream.getvalue().encode()
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def approval(path: Path, digest: str, *, version: str, artifact_id: str,
             predecessor: str | None = None) -> ArtifactApproval:
    approved = Approved(
        artifact_id=artifact_id,
        plugin_id="demo",
        version=version,
        core_api_min="1.1.0",
        core_api_max="1.1.0",
        sha256=digest,
        distribution_name="demo-plugin",
        module_name="demo_plugin",
        entry_point_name="demo",
        manifest_path="demo_plugin/manifest.json",
        source_key=path.name,
        dependencies=(),
        entry_point="demo_plugin:create_plugin",
        predecessor_artifact_id=predecessor,
    )
    return ArtifactApproval(approved)


class PluginArtifactExecutorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.artifact_root = self.root / "approved"
        self.state_root = self.root / "state"
        self.artifact_root.mkdir()
        self.a_path, self.a_hash = make_wheel(self.artifact_root, version="1.0.0", artifact_id="demo-a")
        self.b_path, self.b_hash = make_wheel(self.artifact_root, version="2.0.0", artifact_id="demo-b",
                                              predecessor="demo-a")
        self.a = approval(self.a_path, self.a_hash, version="1.0.0", artifact_id="demo-a")
        self.b = approval(self.b_path, self.b_hash, version="2.0.0", artifact_id="demo-b",
                          predecessor="demo-a")
        self.store = MemoryLifecycleStore()
        self.executor = PluginArtifactExecutor(
            catalog={"demo-a": self.a, "demo-b": self.b},
            artifact_root=self.artifact_root,
            state_root=self.state_root,
            operation_store=self.store,
            environment_installer=FakeEnvironmentInstaller(self.state_root),
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_core_lock_accepts_only_hashed_exact_pins(self):
        lock = self.root / "requirements.lock"
        lock.write_text(
            "# hashed offline lock\nFlask==2.2.5 --hash=sha256:" + "a" * 64 + "\n",
            encoding="utf-8",
        )
        installer = OfflineEnvironmentInstaller.__new__(OfflineEnvironmentInstaller)
        installer.requirements_file = lock
        installer.requirements_sha256 = hashlib.sha256(lock.read_bytes()).hexdigest()
        self.assertEqual(installer._read_lock(), frozenset({"flask==2.2.5"}))

        lock.write_text("Flask==2.2.5\n", encoding="utf-8")
        installer.requirements_sha256 = hashlib.sha256(lock.read_bytes()).hexdigest()
        with self.assertRaises(ArtifactLifecycleError):
            installer._read_lock()
        lock.write_text(
            "Flask==2.2.5 --hash=sha256:" + "a" * 64 + " --extra-index-url=https://invalid.test\n",
            encoding="utf-8",
        )
        installer.requirements_sha256 = hashlib.sha256(lock.read_bytes()).hexdigest()
        with self.assertRaises(ArtifactLifecycleError):
            installer._read_lock()

    def op(self, number, action, target, source):
        registration = self.executor.catalog.get(target) if target else None
        approved = registration.approved if registration else None
        metadata = (json.dumps(asdict(approved), sort_keys=True, separators=(",", ":"))
                    if approved is not None else None)
        row = Operation(
            f"op-{number}", "demo", action, "queued", number, 0, target, source,
            approved.sha256 if approved else None,
            approved.version if approved else None,
            metadata,
        )
        self.store.add(row)
        return row

    def test_installed_wheel_metadata_and_record_verify(self):
        result = _verify_wheel(self.a_path, self.a)
        self.assertEqual(result["artifact_id"], "demo-a")
        self.assertEqual(result["sha256"], self.a_hash)

    def test_record_tamper_rejected_even_when_approval_hash_matches(self):
        bad_path, digest = make_wheel(self.artifact_root, version="3.0.0", artifact_id="demo-c",
                                      corrupt_record=True)
        bad = approval(bad_path, digest, version="3.0.0", artifact_id="demo-c")
        with self.assertRaisesRegex(ArtifactLifecycleError, "wheel_record_hash_mismatch"):
            _verify_wheel(bad_path, bad)

    def test_pth_rejected_before_staging(self):
        bad_path, digest = make_wheel(self.artifact_root, version="4.0.0", artifact_id="demo-d",
                                      extra={"demo_plugin/evil.pth": b"import marker\n"})
        bad = approval(bad_path, digest, version="4.0.0", artifact_id="demo-d")
        with self.assertRaisesRegex(ArtifactLifecycleError, "wheel_pth_file_rejected"):
            _verify_wheel(bad_path, bad)

    def test_archive_traversal_and_casefold_collisions_rejected(self):
        traversal, traversal_hash = make_wheel(
            self.artifact_root, version="5.0.0", artifact_id="demo-e",
            extra={"../outside.txt": b"synthetic"})
        traversal_approval = approval(traversal, traversal_hash, version="5.0.0", artifact_id="demo-e")
        with self.assertRaisesRegex(ArtifactLifecycleError, "invalid_approved_relative_path"):
            _verify_wheel(traversal, traversal_approval)
        collision, collision_hash = make_wheel(
            self.artifact_root, version="6.0.0", artifact_id="demo-f",
            extra={"demo_plugin/Module.py": b"x=1\n", "demo_plugin/module.py": b"x=2\n"})
        collision_approval = approval(collision, collision_hash, version="6.0.0", artifact_id="demo-f")
        with self.assertRaisesRegex(ArtifactLifecycleError, "wheel_casefold_collision"):
            _verify_wheel(collision, collision_approval)

    def test_entrypoint_extras_rejected(self):
        bad_path, digest = make_wheel(
            self.artifact_root, version="7.0.0", artifact_id="demo-g",
            extra={"demo_plugin-7.0.0.dist-info/entry_points.txt":
                   b"[47flare.core.plugins]\ndemo = demo_plugin:create_plugin\n[console_scripts]\nrun-demo = demo_plugin:create_plugin\n"})
        bad = approval(bad_path, digest, version="7.0.0", artifact_id="demo-g")
        with self.assertRaisesRegex(ArtifactLifecycleError, "wheel_core_entry_point_set_invalid"):
            _verify_wheel(bad_path, bad)

    def test_support_wheel_record_validated_and_pth_rejected(self):
        valid, _ = make_wheel(self.artifact_root, version="8.0.0", artifact_id="support")
        _verify_support_wheel(valid)
        unsafe, _ = make_wheel(
            self.artifact_root, version="9.0.0", artifact_id="support-pth",
            extra={"demo_plugin/startup.pth": b"import os\\n"},
        )
        with self.assertRaisesRegex(ArtifactLifecycleError,
                                    "wheelhouse_wheel_executable_startup_file"):
            _verify_support_wheel(unsafe)

    def test_update_rollback_and_remove_preserve_versions(self):
        install = self.op(1, "install", "demo-a", None)
        pending = self.executor.execute_next(worker_id="test-worker")
        self.assertEqual(pending["state"], "composing")
        _confirm(self.executor, install.operation_id, pending, "demo-a")

        update = self.op(2, "update", "demo-b", "demo-a")
        pending = self.executor.execute_next(worker_id="test-worker")
        self.assertEqual(pending["selected_artifact_id"], "demo-b")
        _confirm(self.executor, update.operation_id, pending, "demo-b")

        rollback = self.op(3, "rollback", "demo-a", "demo-b")
        pending = self.executor.execute_next(worker_id="test-worker")
        self.assertEqual(pending["selected_artifact_id"], "demo-a")
        _confirm(self.executor, rollback.operation_id, pending, "demo-a")

        remove = self.op(4, "remove", None, "demo-a")
        pending = self.executor.execute_next(worker_id="test-worker")
        self.assertEqual(pending["selected_artifact_id"], None)
        _confirm(self.executor, remove.operation_id, pending, None)

        self.assertTrue((self.state_root / "artifacts" / "demo" / "1.0.0-demo-a" / self.a_path.name).is_file())
        self.assertTrue((self.state_root / "artifacts" / "demo" / "2.0.0-demo-b" / self.b_path.name).is_file())
        self.assertEqual(self.store.get(remove.operation_id).state, "succeeded")
        self.assertEqual(json.loads((self.state_root / "selection.json").read_text())["plugins"], {})

    def test_failed_fresh_composition_restores_code_selection_only(self):
        install = self.op(1, "install", "demo-a", None)
        pending = self.executor.execute_next(worker_id="test-worker")
        result = self.executor.fail_composition(
            install.operation_id, expected_operation_revision=pending["operation_revision"],
            expected_selection_sha256=pending["selection_sha256"], error_code="composition_failed")
        self.assertTrue(result["selection_restored"])
        self.assertFalse(result["data_rollback"])
        self.assertEqual(json.loads((self.state_root / "selection.json").read_text())["plugins"], {})
        self.assertTrue((self.state_root / "artifacts" / "demo" / "1.0.0-demo-a").is_dir())

    def test_source_artifact_compare_prevents_stale_update(self):
        install = self.op(1, "install", "demo-a", None)
        pending = self.executor.execute_next(worker_id="test-worker")
        _confirm(self.executor, install.operation_id, pending, "demo-a")
        stale = self.op(2, "update", "demo-b", "not-demo-a")
        result = self.executor.execute_next(worker_id="test-worker")
        self.assertEqual(result["error_code"], "source_artifact_changed")
        self.assertEqual(stale.state, "failed")


class ForgeStoreExecutorIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.artifact_root = self.root / "approved"
        self.artifact_root.mkdir()
        self.state_root = self.root / "state"
        self.state_root.mkdir()
        self.state_root.chmod(0o700)
        self.a_path, self.a_hash = make_wheel(self.artifact_root, version="1.0.0", artifact_id="demo-a")
        self.b_path, self.b_hash = make_wheel(self.artifact_root, version="2.0.0", artifact_id="demo-b")
        self.a = self._approved("demo-a", "1.0.0", self.a_path, self.a_hash, None)
        self.b = self._approved("demo-b", "2.0.0", self.b_path, self.b_hash, "demo-a")
        self.store = SQLitePluginLifecycleStore(self.state_root / "operations.sqlite")
        self.store.initialize_schema()
        self.service = PluginLifecycleService(
            store=self.store, approved_artifacts=(self.a, self.b), core_api_version="1.1.0")
        self.executor = PluginArtifactExecutor(
            catalog={
                "demo-a": ArtifactApproval(self.a),
                "demo-b": ArtifactApproval(self.b),
            },
            artifact_root=self.artifact_root,
            state_root=self.state_root,
            operation_store=self.store,
            environment_installer=FakeEnvironmentInstaller(self.state_root),
        )

    def tearDown(self):
        self.temp.cleanup()

    def _approved(self, artifact_id, version, path, digest, predecessor):
        return CoreApprovedArtifact(
            artifact_id=artifact_id,
            plugin_id="demo",
            version=version,
            core_api_min="1.1.0",
            core_api_max="1.1.0",
            sha256=digest,
            distribution_name="demo-plugin",
            module_name="demo_plugin",
            entry_point_name="demo",
            manifest_path="demo_plugin/manifest.json",
            source_key=path.name,
            dependencies=(),
            entry_point="demo_plugin:create_plugin",
            predecessor_artifact_id=predecessor,
        )

    def _submit(self, action, target, installed, key, history=()):
        return self.service.submit(
            plugin_id="demo", action=action, target_artifact_id=target,
            expected_revision=self.store.revision(), installed=installed,
            actor_ref="synthetic-actor-0001", idempotency_key=key,
            previously_applied_artifact_ids=history,
        )

    def test_durable_store_update_rollback_remove_and_recovery_confirmation(self):
        install = self._submit("install", "demo-a", {}, "install-key-0000001")
        pending = self.executor.execute_next(worker_id="g62-test-worker")
        self.assertEqual(pending["state"], "composing")
        self.assertEqual(self.store.get(install.operation_id).state, "composing")
        _confirm(self.executor, install.operation_id, pending, "demo-a")
        self.assertEqual(self.store.get(install.operation_id).state, "succeeded")

        installed_a = {"demo": InstalledArtifact("demo", "demo-a", "1.0.0")}
        update = self._submit("update", "demo-b", installed_a, "update-key-0000001")
        pending = self.executor.execute_next(worker_id="g62-test-worker")
        _confirm(self.executor, update.operation_id, pending, "demo-b")

        installed_b = {"demo": InstalledArtifact("demo", "demo-b", "2.0.0")}
        rollback = self._submit("rollback", "demo-a", installed_b,
                                "rollback-key-00001", ("demo-a", "demo-b"))
        pending = self.executor.execute_next(worker_id="g62-test-worker")
        _confirm(self.executor, rollback.operation_id, pending, "demo-a")

        installed_a = {"demo": InstalledArtifact("demo", "demo-a", "1.0.0")}
        remove = self._submit("remove", None, installed_a, "remove-key-0000001",
                              ("demo-a", "demo-b"))
        pending = self.executor.execute_next(worker_id="g62-test-worker")
        _confirm(self.executor, remove.operation_id, pending, None)
        self.assertEqual(self.store.get(remove.operation_id).state, "succeeded")
        self.assertEqual(self.store.recoverable(), ())

    def test_recovery_replays_interrupted_claim_using_cas(self):
        operation = self._submit("install", "demo-a", {}, "recover-key-000001")
        claimed = self.store.claim_next(worker_id="crashed-worker")
        self.assertEqual(claimed.state, "claimed")
        self.store.transition(
            operation.operation_id, expected_state="claimed",
            expected_revision=claimed.revision, new_state="recovery_required",
            error_code="interrupted")
        pending = self.executor.recover_interrupted(
            operation.operation_id, worker_id="recovery-worker")
        self.assertEqual(pending["state"], "composing")
        self.assertTrue(pending["composition_pending"])
        _confirm(self.executor, operation.operation_id, pending, "demo-a")
        self.assertEqual(self.store.get(operation.operation_id).state, "succeeded")


def _confirm(executor, operation_id, pending, artifact_id):
    return executor.confirm_composition(
        operation_id, applied_artifact_id=artifact_id,
        expected_operation_revision=pending["operation_revision"],
        expected_selection_sha256=pending["selection_sha256"],
    )


if __name__ == "__main__":
    unittest.main()
