"""First fixed-component adapter: MCP 0.3.0 receipt-v2 runtime."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from .service import ApprovedRelease, HostOperationIntent, LifecycleError


MCP_030_RELEASE = "mcp-07b618f"
MCP_030_BUNDLE_SHA256 = "a51f01d4e52c1770ab9bd108569287187a021446c666851af1a77887f406fc85"
MCP_030_BUNDLE_SOURCE = "f7a1c379c924e046742b0286a3a5c979fdd80095"
MCP_030_WHEEL_SHA256 = "8a87ace43c9bc156322e817680208fce15fec49f86500a03267846268bc56a8d"
MCP_030_WHEEL_SOURCE = "07b618f7906622cc89cd8e084188eaa9c4c5c649"
MCP_EMPTY_RELEASE = "mcp-empty"
MCP_EMPTY_ARTIFACT_SHA256 = "0" * 64
MCP_EMPTY_SOURCE = "0" * 40
MCP_M2_PREDECESSOR = "mcp-bde35ee"
MCP_M2_WHEEL_SHA256 = "cb64b1a0a9b134a95b3f26519e6924203a28337e96438db254788fd9440b2653"
MCP_M2_SOURCE = "bde35ee4e9902201896ddb19e6645064e8bfc59e"
MCP_M2_LOCK_SHA256 = "1eb258842436bc78a2097256d8688b9bd037b415c71dca94a213ca994cf78979"
MCP_M2_UNIT_SHA256 = "464ee32a18c688783338f997bd02b058695a955a286e89a3c7b48b990777fa52"
MCP_M2_SOURCE_MEMBERS = {
    "mission_control_mcp/__init__.py": "78033f291569a91eeadd56493ad4e3dcc7dd0e98be322d77664750ab1f7c8c07",
    "mission_control_mcp/healthcheck.py": "35207986db37de4245c85f0034efbfb8d5bbe12cd655ad2691f2260169cb397c",
    "mission_control_mcp/server.py": "050335d67e2ced921fa8b19116ddba4d06b15719d756cbca1ffcfe39ad9030ff",
}
MCP_M2_CONSOLE_SCRIPTS = {
    "mission-control-mcp": "eaf590db75d78134e75672ca5c1e726645076d6121cac3f086ed8f62a1dfb356",
    "mission-control-mcp-check": "6582706486539370613988747324826d5377d1e80c6ee1cd702b90e63a5119d6",
    "mission-control-mcp-healthcheck": "8ecb70ff20dfcef3a45905b4a911bd8fe50b989be2fb34c4dd46f3afb0948f9b",
}
MCP_030_BUNDLE_PATH = Path("/var/lib/47flare/host-lifecycle/artifacts/mcp-actions-a.tar.gz")
_BACKUP_ID = re.compile(r"mcp-host-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z")


class Mcp030RuntimeAdapter:
    """Maps typed actions to the fixed MCP helper API.

    `runtime` is imported by trusted host composition from the already
    provisioned helper. The artifact location is a host constant; the Gateway
    request carries only the release id and approved digest.
    """

    def __init__(self, runtime: Any):
        self._runtime = runtime

    def execute(self, intent: HostOperationIntent, release: ApprovedRelease,
                operation_id: str,
                referenced_operation: Mapping[str, Any] | None) -> Mapping[str, Any]:
        token = self._runtime._HOST_LIFECYCLE_LOCK_TOKEN
        if intent.action == "install":
            _require_mcp_030_release(release)
            backup_id = self._runtime.install(
                str(MCP_030_BUNDLE_PATH), MCP_030_BUNDLE_SHA256, MCP_030_RELEASE,
                _lock_token=token)
            if not isinstance(backup_id, str) or not _BACKUP_ID.fullmatch(backup_id):
                raise LifecycleError("mcp_install_receipt_invalid")
            return {"status": "installed", "release_id": MCP_030_RELEASE,
                    "backup_id": backup_id, "archive_hash_attested": False}
        if intent.action == "verify":
            if (release.release_id == MCP_EMPTY_RELEASE
                    and release.artifact_sha256 == MCP_EMPTY_ARTIFACT_SHA256
                    and release.source_commit == MCP_EMPTY_SOURCE):
                result = self._runtime.verify_uninstalled(_lock_token=token)
                if (not isinstance(result, dict) or result.get("status") != "uninstalled"
                        or result.get("release") != MCP_EMPTY_RELEASE
                        or result.get("archive_hash_attested") is not False):
                    raise LifecycleError("mcp_empty_baseline_verification_failed")
                return {"status": "verified_empty", "release_id": MCP_EMPTY_RELEASE,
                        "archive_hash_attested": False}
            if _is_mcp_m2_predecessor(release):
                result = self._runtime.verify_legacy_m2(
                    release=MCP_M2_PREDECESSOR, _lock_token=token)
                if (not isinstance(result, dict)
                        or result.get("status") != "legacy_live_check"
                        or result.get("release") != MCP_M2_PREDECESSOR
                        or result.get("receipt_present") is not False
                        or result.get("archive_hash_attested") is not False):
                    raise LifecycleError("mcp_legacy_live_check_invalid")
                return {"status": "verified", "release_id": MCP_M2_PREDECESSOR,
                        "reason_code": "legacy_live_check_no_receipt",
                        "archive_hash_attested": False}
            _require_mcp_030_release(release)
            receipt = self._runtime.verify_installed(_lock_token=token)
            if (not isinstance(receipt, dict) or receipt.get("release") != MCP_030_RELEASE
                    or receipt.get("archive_hash_attested") is not False):
                raise LifecycleError("mcp_installed_receipt_invalid")
            digest = hashlib.sha256(json.dumps(
                receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            return {"status": "verified", "release_id": MCP_030_RELEASE,
                    "receipt_sha256": digest, "archive_hash_attested": False}
        if intent.action == "rollback":
            if ("rollback" not in release.actions or release.release_id != intent.release_id
                    or release.artifact_sha256 != intent.artifact_sha256):
                raise LifecycleError("mcp_rollback_target_not_approved")
            prior = _prior_install(referenced_operation)
            backup_id = prior["result"].get("backup_id")
            candidate_release = prior["release_id"]
            if not isinstance(backup_id, str) or not _BACKUP_ID.fullmatch(backup_id):
                raise LifecycleError("mcp_rollback_backup_missing")
            state = self._runtime.recovery_state(backup_id, _lock_token=token)
            expected_previous = None if intent.release_id == MCP_EMPTY_RELEASE else intent.release_id
            if state.get("previous_release") != expected_previous:
                raise LifecycleError("mcp_rollback_target_mismatch")
            result = self._runtime.rollback_install(backup_id, candidate_release,
                                                    _lock_token=token)
            if result.get("status") != "recovered" or result.get("previous_release") != expected_previous:
                raise LifecycleError("mcp_rollback_recovery_required")
            if intent.release_id == MCP_M2_PREDECESSOR:
                verified = self._runtime.verify_legacy_m2(
                    release=MCP_M2_PREDECESSOR, _lock_token=token)
                if (not isinstance(verified, dict)
                        or verified.get("status") != "legacy_live_check"
                        or verified.get("release") != MCP_M2_PREDECESSOR
                        or verified.get("receipt_present") is not False
                        or verified.get("archive_hash_attested") is not False):
                    raise LifecycleError("mcp_rollback_target_verification_failed")
            elif intent.release_id == MCP_EMPTY_RELEASE:
                self._runtime.verify_uninstalled(_lock_token=token)
            return {"status": "rolled_back", "release_id": intent.release_id,
                    "backup_id": backup_id,
                    "reason_code": ("legacy_live_check_no_receipt"
                                    if intent.release_id == MCP_M2_PREDECESSOR else None),
                    "archive_hash_attested": False}
        if intent.action == "recover":
            _require_mcp_030_release(release)
            prior = _prior_install(referenced_operation, recovery=True)
            try:
                state = self._runtime.recovery_state(_lock_token=token)
            except Exception as exc:
                # The dispatcher may have recorded recovery_required even when
                # the helper rejected a request before creating its transaction
                # journal. Reconcile only the exact missing-marker case and only
                # after the helper independently proves the empty baseline.
                if (not isinstance(exc, getattr(self._runtime, "OperationError", ()))
                        or str(exc) != "mcp_recovery_marker_missing"):
                    raise
                referenced_backup = prior["result"].get("backup_id")
                predecessor = self._runtime.verify_no_journal_predecessor(
                    backup_id=referenced_backup, _lock_token=token)
                if (not isinstance(predecessor, dict)
                        or predecessor.get("status") not in {"legacy_live_check", "uninstalled"}
                        or predecessor.get("archive_hash_attested") is not False
                        or predecessor.get("receipt_present", False) is not False):
                    raise LifecycleError("mcp_recovery_baseline_unverified")
                return {"status": "recovered", "release_id": predecessor["release"],
                        "reason_code": "no_mutation_verified",
                        "archive_hash_attested": False}
            if state.get("status") != "recovery_required" or state.get("release") != prior["release_id"]:
                raise LifecycleError("mcp_recovery_reference_mismatch")
            result = self._runtime.recover_install(
                state["backup_id"], state["release"], _lock_token=token)
            if result.get("status") != "recovered":
                raise LifecycleError("mcp_recovery_required")
            previous_release = state["previous_release"]
            if previous_release == MCP_M2_PREDECESSOR:
                verified = self._runtime.verify_legacy_m2(
                    release=MCP_M2_PREDECESSOR, _lock_token=token)
                if (not isinstance(verified, dict)
                        or verified.get("status") != "legacy_live_check"
                        or verified.get("receipt_present") is not False):
                    raise LifecycleError("mcp_recovery_predecessor_verification_failed")
            elif previous_release is None:
                self._runtime.verify_uninstalled(_lock_token=token)
            return {"status": "recovered", "release_id": state["previous_release"],
                    "backup_id": state["backup_id"], "archive_hash_attested": False}
        raise LifecycleError("mcp_action_not_supported")


def _prior_install(prior: Mapping[str, Any] | None, *, recovery: bool = False) -> dict[str, Any]:
    required_state = "recovery_required" if recovery else "succeeded"
    if (not isinstance(prior, Mapping) or prior.get("component_id") != "mission-control-mcp"
            or prior.get("action") != "install" or prior.get("status") != required_state
            or prior.get("release_id") != MCP_030_RELEASE
            or not isinstance(prior.get("result"), Mapping)):
        raise LifecycleError("mcp_operation_reference_invalid")
    return dict(prior)


def mcp_030_approved_release(runtime: Any) -> ApprovedRelease:
    """Build the host-owned release entry from receipt-v2 pins, not request data."""
    approval = runtime.APPROVED_MCP_RELEASES.get(MCP_030_RELEASE)
    if (not isinstance(approval, dict)
            or approval.get("bundle_sha256") != MCP_030_BUNDLE_SHA256
            or approval.get("source_commit") != MCP_030_BUNDLE_SOURCE
            or approval.get("mcp_wheel_sha256") != MCP_030_WHEEL_SHA256
            or approval.get("mcp_wheel_source_commit") != MCP_030_WHEEL_SOURCE):
        raise LifecycleError("mcp_host_approval_pins_mismatch")
    return ApprovedRelease(
        release_id=MCP_030_RELEASE, artifact_sha256=MCP_030_BUNDLE_SHA256,
        source_commit=MCP_030_BUNDLE_SOURCE, adapter=Mcp030RuntimeAdapter(runtime),
        actions=frozenset({"install", "verify", "recover"}),
    )


def mcp_rollback_target_release(runtime: Any, *, release_id: str) -> ApprovedRelease:
    """Bind a rollback target from the host-owned predecessor approval catalog.

    The release must already have an independent host-owned approval record.
    Hashes are read from that record rather than supplied as factory arguments.
    The active predecessor receipt/approval must be imported and reviewed
    before this entry is created.
    """
    if release_id == MCP_030_RELEASE:
        raise LifecycleError("mcp_rollback_target_invalid")
    if release_id == MCP_EMPTY_RELEASE:
        return ApprovedRelease(
            release_id=MCP_EMPTY_RELEASE, artifact_sha256=MCP_EMPTY_ARTIFACT_SHA256,
            source_commit=MCP_EMPTY_SOURCE, adapter=Mcp030RuntimeAdapter(runtime),
            actions=frozenset({"rollback", "verify"}),
        )
    if release_id == MCP_M2_PREDECESSOR:
        legacy = runtime.LEGACY_MCP_PREDECESSORS.get(release_id)
        if (not isinstance(legacy, dict)
                or legacy.get("wheel_sha256") != MCP_M2_WHEEL_SHA256
                or legacy.get("source_commit") != MCP_M2_SOURCE
                or legacy.get("requirements_lock_sha256") != MCP_M2_LOCK_SHA256
                or legacy.get("service_unit_sha256") != MCP_M2_UNIT_SHA256
                or legacy.get("source_members") != MCP_M2_SOURCE_MEMBERS
                or legacy.get("console_scripts") != MCP_M2_CONSOLE_SCRIPTS):
            raise LifecycleError("mcp_legacy_predecessor_pins_mismatch")
        # artifact_sha256 is explicitly the observed MCP wheel digest, not a
        # historic bundle digest or archive attestation.
        return ApprovedRelease(
            release_id=release_id, artifact_sha256=MCP_M2_WHEEL_SHA256,
            source_commit=MCP_M2_SOURCE, adapter=Mcp030RuntimeAdapter(runtime),
            actions=frozenset({"rollback", "verify"}),
        )
    approval = runtime.APPROVED_MCP_RELEASES.get(release_id)
    if (not isinstance(approval, dict)
            or not isinstance(approval.get("bundle_sha256"), str)
            or not isinstance(approval.get("source_commit"), str)):
        raise LifecycleError("mcp_rollback_target_not_approved")
    return ApprovedRelease(
        release_id=release_id, artifact_sha256=approval["bundle_sha256"],
        source_commit=approval["source_commit"], adapter=Mcp030RuntimeAdapter(runtime),
        actions=frozenset({"rollback"}),
    )


def create_mcp_030_host_lifecycle_service(*, runtime: Any, host_id: str,
                                         gateway_id: str, lease_verifier,
                                         ledger, deployment_lock,
                                         authorization_revalidator,
                                         clock=None):
    """Compose the first host component from fixed, locally approved pins.

    All dependencies are supplied by the host-owned composition root. This
    factory accepts neither a path nor an artifact/release selector from a
    network caller and deliberately does not install or bootstrap the runtime.
    """
    from .service import HostLifecycleCatalog, HostLifecycleService

    release = mcp_030_approved_release(runtime)
    empty = mcp_rollback_target_release(runtime, release_id=MCP_EMPTY_RELEASE)
    m2 = mcp_rollback_target_release(runtime, release_id=MCP_M2_PREDECESSOR)
    catalog = HostLifecycleCatalog({"mission-control-mcp": {
        release.release_id: release, empty.release_id: empty, m2.release_id: m2}})
    return HostLifecycleService(
        lease_verifier=lease_verifier, catalog=catalog, ledger=ledger,
        deployment_lock=deployment_lock, host_id=host_id, gateway_id=gateway_id,
        authorization_revalidator=authorization_revalidator, clock=clock)


def _require_mcp_030_release(release: ApprovedRelease) -> None:
    if (release.release_id != MCP_030_RELEASE
            or release.artifact_sha256 != MCP_030_BUNDLE_SHA256
            or release.source_commit != MCP_030_BUNDLE_SOURCE):
        raise LifecycleError("mcp_release_not_approved")


def _is_mcp_m2_predecessor(release: ApprovedRelease) -> bool:
    return (release.release_id == MCP_M2_PREDECESSOR
            and release.artifact_sha256 == MCP_M2_WHEEL_SHA256
            and release.source_commit == MCP_M2_SOURCE
            and "verify" in release.actions)
