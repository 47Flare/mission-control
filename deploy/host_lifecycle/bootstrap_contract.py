"""Out-of-band initial provisioning contract (no lifecycle-helper dependency)."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping

from .service import LifecycleError


# Target identifiers map to fixed host paths and ownership. These identifiers
# are data selectors, never paths supplied to an administrative request.
BOOTSTRAP_TARGETS = {
    "lifecycle_agent": "/usr/local/sbin/47flare-host-lifecycle.py",
    "gateway_public_keys": "/etc/47flare/host-lifecycle/gateway-keys.json",
    "systemd_unit": "/etc/systemd/system/47flare-host-lifecycle.service",
}
_MANIFEST_ID = re.compile(r"host-bootstrap-[a-z0-9][a-z0-9-]{0,40}\Z")
_REQUEST = re.compile(r"[0-9a-f]{32}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40,64}\Z")
_APPROVAL = re.compile(r"[A-Za-z0-9_-]{20,128}\Z")


@dataclass(frozen=True)
class BootstrapIntent:
    manifest_id: str
    approval_reference: str
    request_id: str

    @classmethod
    def parse(cls, raw: Mapping[str, Any]) -> "BootstrapIntent":
        if not isinstance(raw, Mapping) or set(raw) != {
                "manifest_id", "approval_reference", "request_id"}:
            raise LifecycleError("host_bootstrap_intent_invalid")
        manifest = raw["manifest_id"]
        approval = raw["approval_reference"]
        request = raw["request_id"]
        if not isinstance(manifest, str) or not _MANIFEST_ID.fullmatch(manifest):
            raise LifecycleError("host_bootstrap_manifest_invalid")
        if not isinstance(approval, str) or not _APPROVAL.fullmatch(approval):
            raise LifecycleError("host_bootstrap_approval_invalid")
        if not isinstance(request, str) or not _REQUEST.fullmatch(request):
            raise LifecycleError("host_bootstrap_request_invalid")
        return cls(manifest, approval, request)


@dataclass(frozen=True)
class BootstrapManifest:
    """Host-administered manifest. It contains hashes, never target paths."""

    manifest_id: str
    source_commit: str
    target_sha256: Mapping[str, str]
    predecessor_sha256: Mapping[str, tuple[str, ...]]

    def __post_init__(self):
        if not _MANIFEST_ID.fullmatch(self.manifest_id) or not _COMMIT.fullmatch(self.source_commit):
            raise LifecycleError("host_bootstrap_manifest_invalid")
        if not isinstance(self.target_sha256, Mapping) or set(self.target_sha256) != set(BOOTSTRAP_TARGETS):
            raise LifecycleError("host_bootstrap_targets_invalid")
        if not isinstance(self.predecessor_sha256, Mapping) or set(self.predecessor_sha256) != set(BOOTSTRAP_TARGETS):
            raise LifecycleError("host_bootstrap_predecessors_invalid")
        for target in BOOTSTRAP_TARGETS:
            if not isinstance(self.target_sha256[target], str) or not _SHA.fullmatch(self.target_sha256[target]):
                raise LifecycleError("host_bootstrap_hash_invalid")
            values = self.predecessor_sha256[target]
            if not isinstance(values, tuple) or len(values) > 8 or any(
                    not isinstance(value, str) or not _SHA.fullmatch(value) for value in values):
                raise LifecycleError("host_bootstrap_predecessor_hash_invalid")


class BootstrapApprovalVerifier:
    """Separate admin-provisioner port; never implemented by lifecycle agent."""

    def verify(self, approval_reference: str, manifest: BootstrapManifest) -> bool:
        raise NotImplementedError


class BootstrapArtifactReader:
    """Reads a pinned package from an admin-owned local artifact store."""

    def read(self, manifest_id: str, target_id: str) -> bytes:
        raise NotImplementedError
