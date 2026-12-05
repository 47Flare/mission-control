import unittest

from deploy.host_lifecycle.mcp_adapter import (
    MCP_030_BUNDLE_PATH,
    MCP_030_BUNDLE_SHA256,
    MCP_030_RELEASE,
    MCP_M2_PREDECESSOR,
    MCP_M2_SOURCE,
    MCP_M2_WHEEL_SHA256,
    MCP_M2_LOCK_SHA256,
    MCP_M2_UNIT_SHA256,
    MCP_M2_SOURCE_MEMBERS,
    MCP_M2_CONSOLE_SCRIPTS,
    Mcp030RuntimeAdapter,
    create_mcp_030_host_lifecycle_service,
    mcp_030_approved_release,
    mcp_rollback_target_release,
)
from deploy.mcp import host_runtime
from deploy.host_lifecycle.service import HostOperationIntent, LifecycleError


class FakeRuntime:
    class OperationError(RuntimeError):
        pass

    def __init__(self):
        self._HOST_LIFECYCLE_LOCK_TOKEN = object()
        self.APPROVED_MCP_RELEASES = {MCP_030_RELEASE: {
            "source_commit": "f7a1c379c924e046742b0286a3a5c979fdd80095",
            "mcp_wheel_source_commit": "07b618f7906622cc89cd8e084188eaa9c4c5c649",
            "bundle_sha256": MCP_030_BUNDLE_SHA256,
            "mcp_wheel_sha256": "8a87ace43c9bc156322e817680208fce15fec49f86500a03267846268bc56a8d",
        }}
        self.LEGACY_MCP_PREDECESSORS = {MCP_M2_PREDECESSOR: {
            "source_commit": MCP_M2_SOURCE, "wheel_sha256": MCP_M2_WHEEL_SHA256,
            "requirements_lock_sha256": MCP_M2_LOCK_SHA256,
            "service_unit_sha256": MCP_M2_UNIT_SHA256,
            "source_members": MCP_M2_SOURCE_MEMBERS,
            "console_scripts": MCP_M2_CONSOLE_SCRIPTS,
        }}
        self.calls = []
        self._state = {"status": "recovery_required", "release": MCP_030_RELEASE,
                       "backup_id": "mcp-host-20261205T010203Z-abcdef01",
                       "previous_release": "mcp-legacy123"}

    def install(self, bundle_path, sha, release, *, _lock_token=None):
        self.calls.append(("install", bundle_path, sha, release, _lock_token))
        return "mcp-host-20261205T010203Z-abcdef01"

    def verify_installed(self, *, _lock_token=None):
        self.calls.append(("verify", _lock_token))
        return {"release": MCP_030_RELEASE, "archive_hash_attested": False,
                "inventory_sha256": "e" * 64}

    def recovery_state(self, backup_id=None, *, _lock_token=None):
        self.calls.append(("recovery_state", backup_id, _lock_token))
        if self._state.get("status") == "missing_marker":
            raise self.OperationError("mcp_recovery_marker_missing")
        return dict(self._state)

    def rollback_install(self, backup_id, release, *, _lock_token=None):
        self.calls.append(("rollback", backup_id, release, _lock_token))
        return {"status": "recovered", "backup_id": backup_id,
                "previous_release": self._state.get("previous_release")}

    def verify_uninstalled(self, *, _lock_token=None):
        self.calls.append(("verify_uninstalled", _lock_token))
        return {"status": "uninstalled", "release": "mcp-empty",
                "archive_hash_attested": False}

    def verify_legacy_m2(self, *, release, _lock_token=None):
        self.calls.append(("verify_legacy_m2", release, _lock_token))
        return {"status": "legacy_live_check", "release": release,
                "receipt_present": False, "archive_hash_attested": False}

    def verify_no_journal_predecessor(self, *, backup_id=None, _lock_token=None):
        self.calls.append(("verify_no_journal_predecessor", backup_id, _lock_token))
        return {"status": "legacy_live_check", "release": MCP_M2_PREDECESSOR,
                "receipt_present": False, "archive_hash_attested": False}

    def recover_install(self, backup_id, release, *, _lock_token=None):
        self.calls.append(("recover", backup_id, release, _lock_token))
        return {"status": "recovered", "backup_id": backup_id}


def intent(action, release_id=MCP_030_RELEASE, sha=MCP_030_BUNDLE_SHA256,
           reference=None):
    value = {
        "component_id": "mission-control-mcp", "host_id": "lab-host", "action": action,
        "release_id": release_id, "artifact_sha256": sha,
        "idempotency_key": "mcp-operation-key-0001", "request_id": "1" * 32,
        "desired_generation": 1,
    }
    if reference:
        value["referenced_operation_id"] = reference
    return HostOperationIntent.parse(value)


class McpAdapterTests(unittest.TestCase):
    def setUp(self):
        self.runtime = FakeRuntime()
        self.adapter = Mcp030RuntimeAdapter(self.runtime)
        self.approved = mcp_030_approved_release(self.runtime)

    def test_candidate_pins_and_fixed_bundle_path(self):
        result = self.adapter.execute(intent("install"), self.approved,
                                      "a" * 32, None)
        self.assertEqual(result["status"], "installed")
        self.assertFalse(result["archive_hash_attested"])
        self.assertEqual(self.runtime.calls[0][1], str(MCP_030_BUNDLE_PATH))
        self.assertEqual(self.runtime.calls[0][2], MCP_030_BUNDLE_SHA256)
        self.assertIs(self.runtime.calls[0][4], self.runtime._HOST_LIFECYCLE_LOCK_TOKEN)

    def test_verify_returns_receipt_digest_without_claiming_archive_attestation(self):
        result = self.adapter.execute(intent("verify"), self.approved,
                                      "b" * 32, None)
        self.assertEqual(result["status"], "verified")
        self.assertRegex(result["receipt_sha256"], r"^[0-9a-f]{64}$")
        self.assertFalse(result["archive_hash_attested"])

    def test_rollback_requires_catalogued_target_and_matching_backup(self):
        self.runtime.APPROVED_MCP_RELEASES["mcp-legacy123"] = {
            "source_commit": "1" * 40,
            "bundle_sha256": "b" * 64,
        }
        target = mcp_rollback_target_release(
            self.runtime, release_id="mcp-legacy123")
        prior = {"component_id": "mission-control-mcp", "action": "install",
                 "release_id": MCP_030_RELEASE, "status": "succeeded",
                 "result": {"backup_id": "mcp-host-20261205T010203Z-abcdef01"}}
        result = self.adapter.execute(
            intent("rollback", "mcp-legacy123", "b" * 64, "2" * 32), target,
            "c" * 32, prior)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(result["release_id"], "mcp-legacy123")
        self.assertFalse(result["archive_hash_attested"])
        self.assertEqual(self.runtime.calls[-1][0], "rollback")

    def test_m2_predecessor_is_catalogued_for_rollback_and_live_verify(self):
        # Keep the Core adapter's rollback catalog synchronized with the
        # independently pinned installed M2 helper inventory.
        self.assertEqual(
            MCP_M2_CONSOLE_SCRIPTS,
            host_runtime.LEGACY_MCP_PREDECESSORS[MCP_M2_PREDECESSOR]["console_scripts"],
        )
        target = mcp_rollback_target_release(self.runtime, release_id=MCP_M2_PREDECESSOR)
        self.assertEqual(target.artifact_sha256, MCP_M2_WHEEL_SHA256)
        self.assertEqual(target.source_commit, MCP_M2_SOURCE)
        self.assertEqual(target.actions, frozenset({"rollback", "verify"}))
        raw = intent("verify", MCP_M2_PREDECESSOR, MCP_M2_WHEEL_SHA256)
        result = self.adapter.execute(HostOperationIntent.parse(raw.as_dict()), target,
                                      "a" * 32, None)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["reason_code"], "legacy_live_check_no_receipt")
        self.assertFalse(result["archive_hash_attested"])
        self.assertEqual(self.runtime.calls[-1][0], "verify_legacy_m2")

    def test_explicit_m2_rollback_is_followed_by_live_verification(self):
        self.runtime._state["previous_release"] = MCP_M2_PREDECESSOR
        target = mcp_rollback_target_release(self.runtime, release_id=MCP_M2_PREDECESSOR)
        prior = {"component_id": "mission-control-mcp", "action": "install",
                 "release_id": MCP_030_RELEASE, "status": "succeeded",
                 "result": {"backup_id": "mcp-host-20261205T010203Z-abcdef01"}}
        raw = intent("rollback", MCP_M2_PREDECESSOR, MCP_M2_WHEEL_SHA256,
                     "2" * 32).as_dict()
        result = self.adapter.execute(HostOperationIntent.parse(raw), target,
                                      "c" * 32, prior)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(result["release_id"], MCP_M2_PREDECESSOR)
        self.assertEqual(result["reason_code"], "legacy_live_check_no_receipt")
        self.assertEqual(self.runtime.calls[-1][0], "verify_legacy_m2")

    def test_m2_target_pins_must_match_live_predecessor_allowlist(self):
        self.runtime.LEGACY_MCP_PREDECESSORS[MCP_M2_PREDECESSOR]["wheel_sha256"] = "0" * 64
        with self.assertRaisesRegex(LifecycleError, "mcp_legacy_predecessor_pins_mismatch"):
            mcp_rollback_target_release(self.runtime, release_id=MCP_M2_PREDECESSOR)

    def test_m2_target_rejects_unexpected_lock_or_unit_pin(self):
        self.runtime.LEGACY_MCP_PREDECESSORS[MCP_M2_PREDECESSOR]["service_unit_sha256"] = "0" * 64
        with self.assertRaisesRegex(LifecycleError, "mcp_legacy_predecessor_pins_mismatch"):
            mcp_rollback_target_release(self.runtime, release_id=MCP_M2_PREDECESSOR)

    def test_rollback_release_cannot_be_fabricated_outside_host_approval(self):
        with self.assertRaisesRegex(LifecycleError, "mcp_rollback_target_not_approved"):
            mcp_rollback_target_release(self.runtime, release_id="mcp-unreviewed")

    def test_first_install_can_roll_back_to_the_explicit_empty_baseline(self):
        from deploy.host_lifecycle.mcp_adapter import (
            MCP_EMPTY_ARTIFACT_SHA256, MCP_EMPTY_RELEASE, mcp_rollback_target_release)
        self.runtime._state = {"status": "installed", "release": MCP_030_RELEASE,
                               "backup_id": "mcp-host-20261205T010203Z-abcdef01",
                               "previous_release": None}
        target = mcp_rollback_target_release(self.runtime, release_id=MCP_EMPTY_RELEASE)
        prior = {"component_id": "mission-control-mcp", "action": "install",
                 "release_id": MCP_030_RELEASE, "status": "succeeded",
                 "result": {"backup_id": self.runtime._state["backup_id"]}}
        raw = intent("rollback", MCP_EMPTY_RELEASE, MCP_EMPTY_ARTIFACT_SHA256,
                     "4" * 32).as_dict()
        result = self.adapter.execute(HostOperationIntent.parse(raw), target,
                                      "5" * 32, prior)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(result["release_id"], MCP_EMPTY_RELEASE)
        self.assertIsNone(result.get("previous_release"))

    def test_empty_baseline_verify_uses_host_helper_read_only_result(self):
        from deploy.host_lifecycle.mcp_adapter import (
            MCP_EMPTY_ARTIFACT_SHA256, MCP_EMPTY_RELEASE, mcp_rollback_target_release)
        target = mcp_rollback_target_release(self.runtime, release_id=MCP_EMPTY_RELEASE)
        raw = intent("verify", MCP_EMPTY_RELEASE, MCP_EMPTY_ARTIFACT_SHA256).as_dict()
        result = self.adapter.execute(HostOperationIntent.parse(raw), target,
                                      "6" * 32, None)
        self.assertEqual(result["status"], "verified_empty")
        self.assertFalse(result["archive_hash_attested"])
        self.assertEqual(self.runtime.calls[-1][0], "verify_uninstalled")

    def test_recover_uses_only_marked_transaction_and_referenced_install(self):
        prior = {"component_id": "mission-control-mcp", "action": "install",
                 "release_id": MCP_030_RELEASE, "status": "recovery_required", "result": {}}
        result = self.adapter.execute(
            intent("recover", MCP_030_RELEASE, MCP_030_BUNDLE_SHA256, "3" * 32),
            self.approved, "d" * 32, prior)
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(self.runtime.calls[-1][0], "recover")

    def test_recover_reconciles_missing_transaction_only_after_predecessor_live_verify(self):
        self.runtime._state = {"status": "missing_marker"}
        prior = {"component_id": "mission-control-mcp", "action": "install",
                 "release_id": MCP_030_RELEASE, "status": "recovery_required", "result": {}}
        result = self.adapter.execute(
            intent("recover", MCP_030_RELEASE, MCP_030_BUNDLE_SHA256, "7" * 32),
            self.approved, "8" * 32, prior)
        self.assertEqual(result["status"], "recovered")
        self.assertEqual(result["release_id"], MCP_M2_PREDECESSOR)
        self.assertEqual(result["reason_code"], "no_mutation_verified")
        self.assertEqual([call[0] for call in self.runtime.calls],
                         ["recovery_state", "verify_no_journal_predecessor"])

    def test_unapproved_bundle_pin_is_denied(self):
        runtime = FakeRuntime()
        runtime.APPROVED_MCP_RELEASES[MCP_030_RELEASE]["bundle_sha256"] = "0" * 64
        with self.assertRaisesRegex(LifecycleError, "mcp_host_approval_pins_mismatch"):
            mcp_030_approved_release(runtime)

    def test_host_composition_uses_only_fixed_mcp_030_catalog(self):
        verifier, ledger, lock = object(), object(), object()
        revalidate = lambda _claims, _intent: True
        service = create_mcp_030_host_lifecycle_service(
            runtime=self.runtime, host_id="lab-host", gateway_id="core-gateway",
            lease_verifier=verifier, ledger=ledger, deployment_lock=lock,
            authorization_revalidator=revalidate)
        self.assertIs(service._lease_verifier, verifier)
        self.assertIs(service._ledger, ledger)
        self.assertIs(service._deployment_lock, lock)
        self.assertIs(service._authorization_revalidator, revalidate)
        self.assertEqual(service._catalog.resolve(
            "mission-control-mcp", MCP_030_RELEASE, "verify", MCP_030_BUNDLE_SHA256).release_id,
            MCP_030_RELEASE)
        self.assertEqual(service._catalog.resolve(
            "mission-control-mcp", MCP_M2_PREDECESSOR, "verify", MCP_M2_WHEEL_SHA256).release_id,
            MCP_M2_PREDECESSOR)
        with self.assertRaisesRegex(LifecycleError, "host_release_not_approved"):
            service._catalog.resolve("mission-control-mcp", "mcp-unreviewed", "verify", "a" * 64)

    def test_internal_mcp_api_reuses_dispatcher_lock_without_reopening_it(self):
        token = host_runtime._HOST_LIFECYCLE_LOCK_TOKEN
        with host_runtime._lock(token):
            with host_runtime._lock(token):
                pass
        with host_runtime._shared_existing_lock(token):
            pass


if __name__ == "__main__":
    unittest.main()
