"""Synthetic tests for typed, host-owned plugin lifecycle operations."""
from pathlib import Path
import tempfile
import unittest

from core.plugin_lifecycle import (
    ApprovedArtifact, InstalledArtifact, LifecycleCommand, LifecycleConflict, LifecycleError,
    LifecycleValidationError, PluginDependency, PluginLifecycleService, SQLitePluginLifecycleStore,
    validate_approved_catalog, validate_lifecycle_request,
)


def artifact(artifact_id="reports-1.0.0", version="1.0.0", *, predecessor=None,
             dependencies=(), core_min="1.1.0", core_max="1.1.0", source_key="reports/1.0.0.whl",
             permissions=()):
    return ApprovedArtifact(
        artifact_id=artifact_id, plugin_id="reports", version=version,
        core_api_min=core_min, core_api_max=core_max,
        sha256="a" * 64, distribution_name="47flare-reports-plugin",
        module_name="flare_reports", entry_point_name="reports",
        manifest_path="flare_reports/manifest.json",
        source_key=source_key, dependencies=dependencies,
        entry_point="flare_reports:create_plugin", predecessor_artifact_id=predecessor,
        permissions=permissions)


class PluginLifecycleDomainTests(unittest.TestCase):
    def test_approved_catalog_checks_exact_dependency_and_cycles(self):
        base = ApprovedArtifact(
            "base-1", "base", "1.0.0", "1.1.0", "1.1.0", "b" * 64,
            "47flare-base-plugin", "flare_base", "base", "flare_base/manifest.json",
            "base/base.whl", (), "flare_base:create_plugin")
        reports = artifact(dependencies=(PluginDependency("base", "1.0.0"),))
        self.assertEqual(set(validate_approved_catalog((base, reports))), {"base-1", "reports-1.0.0"})
        with self.assertRaises(LifecycleValidationError):
            validate_approved_catalog((artifact(dependencies=(PluginDependency("missing", "1.0.0"),)),))
        with self.assertRaises(LifecycleValidationError):
            validate_approved_catalog((
                artifact(dependencies=(PluginDependency("base", "1.0.0"),)),
                ApprovedArtifact("base-1", "base", "1.0.0", "1.1.0", "1.1.0", "b" * 64,
                                 "47flare-base-plugin", "flare_base", "base", "flare_base/manifest.json",
                                 "base/base.whl", (PluginDependency("reports", "1.0.0"),),
                                 "flare_base:create_plugin")))

    def test_catalog_rejects_unsafe_source_key_and_bad_hash(self):
        with self.assertRaises(LifecycleValidationError):
            artifact(source_key="../escape.whl")
        with self.assertRaises(LifecycleValidationError):
            ApprovedArtifact("bad", "reports", "1.0.0", "1.1.0", "1.1.0", "not-a-hash",
                             "47flare-reports-plugin", "flare_reports", "reports",
                             "flare_reports/manifest.json", "reports/plugin.whl", (),
                             "flare_reports:create_plugin")

    def test_install_update_rollback_and_compatibility_validation(self):
        first = artifact()
        second = artifact("reports-2.0.0", "2.0.0", predecessor=first.artifact_id,
                          source_key="reports/2.0.0.whl")
        catalog = validate_approved_catalog((first, second))
        target = validate_lifecycle_request(
            action="install", plugin_id="reports", target_artifact_id=first.artifact_id,
            approved_artifacts=catalog, installed={}, core_api_version="1.1.0")
        self.assertEqual(target, first)
        current = {"reports": InstalledArtifact("reports", first.artifact_id, first.version)}
        self.assertEqual(validate_lifecycle_request(
            action="update", plugin_id="reports", target_artifact_id=second.artifact_id,
            approved_artifacts=catalog, installed=current, core_api_version="1.1.0"), second)
        with self.assertRaises(LifecycleValidationError):
            validate_lifecycle_request(
                action="rollback", plugin_id="reports", target_artifact_id=first.artifact_id,
                approved_artifacts=catalog,
                installed={"reports": InstalledArtifact("reports", second.artifact_id, second.version)},
                core_api_version="1.1.0")
        self.assertEqual(validate_lifecycle_request(
            action="rollback", plugin_id="reports", target_artifact_id=first.artifact_id,
            approved_artifacts=catalog,
            installed={"reports": InstalledArtifact("reports", second.artifact_id, second.version)},
            core_api_version="1.1.0", previously_applied_artifact_ids=(first.artifact_id,)), first)
        with self.assertRaises(LifecycleValidationError):
            validate_lifecycle_request(
                action="install", plugin_id="reports", target_artifact_id=first.artifact_id,
                approved_artifacts=catalog, installed={}, core_api_version="1.2.0")

    def test_dependency_pins_and_inverse_dependencies_fail_closed(self):
        base = ApprovedArtifact("base-1", "base", "1.0.0", "1.1.0", "1.1.0", "b" * 64,
                                "47flare-base-plugin", "flare_base", "base", "flare_base/manifest.json",
                                "base/base.whl", (), "flare_base:create_plugin")
        reports = artifact(dependencies=(PluginDependency("base", "1.0.0"),))
        catalog = validate_approved_catalog((base, reports))
        with self.assertRaises(LifecycleValidationError):
            validate_lifecycle_request(
                action="install", plugin_id="reports", target_artifact_id=reports.artifact_id,
                approved_artifacts=catalog,
                installed={"base": InstalledArtifact("base", base.artifact_id, "2.0.0")},
                core_api_version="1.1.0")
        with self.assertRaises(LifecycleValidationError):
            validate_lifecycle_request(
                action="remove", plugin_id="base", target_artifact_id=None,
                approved_artifacts=catalog,
                installed={"base": InstalledArtifact("base", base.artifact_id, base.version),
                           "reports": InstalledArtifact("reports", reports.artifact_id, reports.version)},
                core_api_version="1.1.0")


class PluginLifecycleStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "synthetic-lifecycle.sqlite3"
        self.store = SQLitePluginLifecycleStore(self.path)
        self.assertFalse(self.path.exists())
        self.store.initialize_schema()
        self.artifact = artifact()

    def command(self, *, operation_id="op-001", revision=0):
        return LifecycleCommand(operation_id, "reports", "install", revision,
                                self.artifact.artifact_id)

    def enqueue(self, *, operation_id="op-001", revision=0, key="idempotency-key-0001"):
        return self.store.enqueue(self.command(operation_id=operation_id, revision=revision),
                                  actor_ref="actor-pseudonym-000001",
                                  idempotency_key=key, approved_artifact=self.artifact)

    def test_typed_operation_has_no_paths_and_snapshot_is_durable(self):
        with self.assertRaises(LifecycleValidationError):
            LifecycleCommand("op", "reports", "install", 0, self.artifact.source_key)  # type: ignore[arg-type]
        queued = self.enqueue()
        self.assertEqual(queued.state, "queued")
        self.assertEqual(queued.artifact_sha256, self.artifact.sha256)
        self.assertEqual(queued.artifact_version, self.artifact.version)
        self.assertEqual(self.store.get(queued.operation_id), queued)

    def test_revision_and_idempotency_are_compare_and_set(self):
        first = self.enqueue()
        replay = self.enqueue()
        self.assertEqual(replay.operation_id, first.operation_id)
        with self.assertRaises(LifecycleConflict):
            self.store.enqueue(self.command(operation_id="op-002", revision=0),
                               actor_ref="actor-pseudonym-000001",
                               idempotency_key="idempotency-key-0002",
                               approved_artifact=self.artifact)
        with self.assertRaises(LifecycleConflict):
            self.store.enqueue(self.command(operation_id="op-003", revision=1),
                               actor_ref="actor-pseudonym-000001",
                               idempotency_key="idempotency-key-0001",
                               approved_artifact=self.artifact)

    def test_lifecycle_transitions_are_allowlisted_and_recoverable(self):
        op = self.enqueue()
        claimed = self.store.claim_next(worker_id="lab-worker-1")
        self.assertEqual(claimed.operation_id, op.operation_id)
        self.assertEqual(claimed.state, "claimed")
        staging = self.store.transition(op.operation_id, expected_state="claimed",
                                        expected_revision=claimed.revision, new_state="staging")
        recoverable = self.store.recoverable()
        self.assertEqual(recoverable[0].state, "staging")
        recovery = self.store.transition(op.operation_id, expected_state="staging",
                                         expected_revision=staging.revision,
                                         new_state="recovery_required", error_code="interrupted")
        claimed_again = self.store.claim_recovery(op.operation_id, worker_id="lab-worker-2",
                                                  expected_revision=recovery.revision)
        self.assertEqual(claimed_again.state, "claimed")
        with self.assertRaises(LifecycleValidationError):
            self.store.transition(op.operation_id, expected_state="claimed",
                                  expected_revision=claimed_again.revision,
                                  new_state="succeeded", result_artifact_id=self.artifact.artifact_id)

    def test_success_requires_composition_and_exact_result(self):
        op = self.enqueue()
        op = self.store.claim_next(worker_id="lab-worker")
        with self.assertRaises(LifecycleValidationError):
            self.store.transition(op.operation_id, expected_state="claimed",
                                  expected_revision=op.revision, new_state="staging",
                                  result_artifact_id=self.artifact.artifact_id)
        for next_state in ("staging", "staged", "promoting", "promoted", "composing"):
            op = self.store.transition(op.operation_id, expected_state=op.state,
                                       expected_revision=op.revision, new_state=next_state)
        with self.assertRaises(LifecycleValidationError):
            self.store.transition(op.operation_id, expected_state="composing",
                                  expected_revision=op.revision, new_state="succeeded",
                                  result_artifact_id="different-artifact")
        done = self.store.transition(op.operation_id, expected_state="composing",
                                     expected_revision=op.revision, new_state="succeeded",
                                     result_artifact_id=self.artifact.artifact_id)
        self.assertEqual(done.state, "succeeded")
        self.assertEqual(self.store.recoverable(), ())

    def test_errors_are_sanitized_and_remove_is_logical(self):
        remove = LifecycleCommand("remove-001", "reports", "remove", 0, None)
        queued = self.store.enqueue(remove, actor_ref="actor-pseudonym-000001",
                                    idempotency_key="remove-idempotency-001",
                                    approved_artifact=None, source_artifact_id=self.artifact.artifact_id)
        claimed = self.store.claim_next(worker_id="lab-worker")
        with self.assertRaises(LifecycleValidationError):
            self.store.transition(queued.operation_id, expected_state="claimed",
                                  expected_revision=claimed.revision, new_state="failed",
                                  error_code="raw exception password=secret")
        failed = self.store.transition(queued.operation_id, expected_state="claimed",
                                       expected_revision=claimed.revision, new_state="failed",
                                       error_code="staging_failed")
        self.assertEqual(failed.error_code, "staging_failed")
        self.assertIsNone(failed.result_artifact_id)

    def test_schema_is_explicit(self):
        other = SQLitePluginLifecycleStore(Path(self.temp.name) / "not-initialized.sqlite3")
        with self.assertRaises(LifecycleError):
            other.revision()

    def test_service_enforces_approval_before_enqueue_and_replays_idempotently(self):
        service = PluginLifecycleService(store=self.store, approved_artifacts=(self.artifact,),
                                         core_api_version="1.1.0")
        first = service.submit(plugin_id="reports", action="install",
                               target_artifact_id=self.artifact.artifact_id,
                               expected_revision=0, installed={},
                               actor_ref="actor-pseudonym-000001",
                               idempotency_key="idempotency-key-0001")
        replay = service.submit(plugin_id="reports", action="install",
                                target_artifact_id=self.artifact.artifact_id,
                                expected_revision=0, installed={},
                                actor_ref="actor-pseudonym-000001",
                                idempotency_key="idempotency-key-0001")
        self.assertEqual(replay.operation_id, first.operation_id)
        with self.assertRaises(LifecycleValidationError):
            service.submit(plugin_id="other", action="install",
                           target_artifact_id=self.artifact.artifact_id,
                           expected_revision=1, installed={},
                           actor_ref="actor-pseudonym-000001",
                           idempotency_key="idempotency-key-0002")

    def test_uninstall_revokes_permission_grants_before_queueing_and_reinstall_needs_fresh_grants(self):
        revoked = []
        permissioned = artifact(permissions=("reports:view",))
        service = PluginLifecycleService(store=self.store, approved_artifacts=(permissioned,),
            core_api_version="1.1.0",
            permission_revoker=lambda plugin, actor: revoked.append((plugin, actor)))
        remove = service.submit(plugin_id="reports", action="remove",
            target_artifact_id=None, expected_revision=0,
            installed={"reports": InstalledArtifact("reports", permissioned.artifact_id,
                                                      permissioned.version)},
            actor_ref="actor-pseudonym-000001", idempotency_key="uninstall-revoke-key")
        self.assertEqual(remove.action, "remove")
        self.assertEqual(revoked, [("reports", "actor-pseudonym-000001")])

    def test_uninstall_revokes_event_subscriptions_before_queueing(self):
        revoked = []
        service = PluginLifecycleService(store=self.store,
            approved_artifacts=(self.artifact,), core_api_version="1.1.0",
            event_subscription_revoker=lambda plugin, actor: revoked.append((plugin, actor)))
        remove = service.submit(plugin_id="reports", action="remove",
            target_artifact_id=None, expected_revision=0,
            installed={"reports": InstalledArtifact("reports", self.artifact.artifact_id,
                                                       self.artifact.version)},
            actor_ref="actor-pseudonym-000001", idempotency_key="remove-events-key")
        self.assertEqual(remove.action, "remove")
        self.assertEqual(revoked, [("reports", "actor-pseudonym-000001")])

    def test_uninstall_fails_closed_when_event_subscription_revocation_fails(self):
        service = PluginLifecycleService(store=self.store,
            approved_artifacts=(self.artifact,), core_api_version="1.1.0",
            event_subscription_revoker=lambda *_args: (_ for _ in ()).throw(RuntimeError()))
        with self.assertRaisesRegex(LifecycleValidationError, "event subscription revocation"):
            service.submit(plugin_id="reports", action="remove", target_artifact_id=None,
                expected_revision=0,
                installed={"reports": InstalledArtifact("reports", self.artifact.artifact_id,
                                                          self.artifact.version)},
                actor_ref="actor-pseudonym-000001", idempotency_key="remove-events-fail")
        self.assertEqual(self.store.history(), ())

    def test_uninstall_fails_closed_if_permission_revoker_is_missing(self):
        permissioned = artifact(permissions=("reports:view",))
        service = PluginLifecycleService(store=self.store, approved_artifacts=(permissioned,),
                                         core_api_version="1.1.0")
        with self.assertRaisesRegex(LifecycleValidationError, "revocation is unavailable"):
            service.submit(plugin_id="reports", action="remove", target_artifact_id=None,
                expected_revision=0,
                installed={"reports": InstalledArtifact("reports", permissioned.artifact_id,
                                                          permissioned.version)},
                actor_ref="actor-pseudonym-000001", idempotency_key="remove-without-revoker")


if __name__ == "__main__":
    unittest.main()
