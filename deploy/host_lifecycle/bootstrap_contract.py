"""Out-of-band initial provisioning contract (no lifecycle-helper dependency)."""
from __future__ import annotations

from dataclasses import dataclass
import re
from types import MappingProxyType
import base64
import json
import os
from pathlib import Path
import stat
import time
from typing import Any, Mapping

from .service import LifecycleError


# Target identifiers map to fixed host paths and ownership. These identifiers
# are data selectors, never paths supplied to an administrative request.
BOOTSTRAP_TARGETS = {
    "lifecycle_agent": "/usr/local/sbin/47flare-host-lifecycle.py",
    "runtime_launcher": "/usr/local/sbin/47flare-host-lifecycle-runtime.py",
    "mcp_runtime_helper": "/usr/local/sbin/47flare-mcp-host-runtime.py",
    "gateway_public_keys": "/etc/47flare/host-lifecycle/lease-keys.json",
    "gateway_config": "/etc/47flare/host-lifecycle/gateway.json",
    "host_config": "/etc/47flare/host-lifecycle/host.json",
    "core_config": "/etc/47flare/host-lifecycle/core.json",
    "transport_ca": "/etc/47flare/host-lifecycle/ca.pem",
    "core_lease_signing_key": "/etc/47flare/host-lifecycle/core-lease.key",
    "core_gateway_certificate": "/etc/47flare/host-lifecycle/core-gateway.pem",
    "core_gateway_private_key": "/etc/47flare/host-lifecycle/core-gateway.key",
    "core_control_certificate": "/etc/47flare/host-lifecycle/core-control.pem",
    "core_control_private_key": "/etc/47flare/host-lifecycle/core-control.key",
    "gateway_certificate": "/etc/47flare/host-lifecycle/gateway.pem",
    "gateway_private_key": "/etc/47flare/host-lifecycle/gateway.key",
    "gateway_core_certificate": "/etc/47flare/host-lifecycle/gateway-core.pem",
    "gateway_core_private_key": "/etc/47flare/host-lifecycle/gateway-core.key",
    "host_certificate": "/etc/47flare/host-lifecycle/host.pem",
    "host_private_key": "/etc/47flare/host-lifecycle/host.key",
    "host_core_certificate": "/etc/47flare/host-lifecycle/host-core.pem",
    "host_core_private_key": "/etc/47flare/host-lifecycle/host-core.key",
    "mcp_bundle": "/var/lib/47flare/host-lifecycle/artifacts/mcp-actions-a.tar.gz",
    "systemd_unit": "/etc/systemd/system/47flare-host-lifecycle.service",
    "gateway_systemd_unit": "/etc/systemd/system/47flare-host-lifecycle-gateway.service",
    "core_control_systemd_unit": "/etc/systemd/system/47flare-host-lifecycle-core-control.service",
    "audit_retry_systemd_unit": "/etc/systemd/system/47flare-host-lifecycle-audit-retry.service",
    "audit_retry_timer": "/etc/systemd/system/47flare-host-lifecycle-audit-retry.timer",
    "systemd_target": "/etc/systemd/system/47flare-host-lifecycle.target",
    "global_deployment_lock_tmpfiles": "/etc/tmpfiles.d/47flare-host-lifecycle.conf",
    "core_mcp_env": "/opt/47flare-core-standalone/instance/mcp-core-oauth.env",
    "mcp_service_env": "/opt/47flare-core-standalone/instance/mcp-service.env",
    "core_mcp_dropin": "/etc/systemd/system/47flare-core-standalone.service.d/99-mcp-oauth.conf",
}
BOOTSTRAP_TARGET_MODES = {
    "lifecycle_agent": 0o755,
    "runtime_launcher": 0o755,
    "mcp_runtime_helper": 0o755,
    "gateway_public_keys": 0o640,
    "gateway_config": 0o640,
    "host_config": 0o600,
    "core_config": 0o640,
    "transport_ca": 0o644,
    "core_lease_signing_key": 0o640,
    "core_gateway_certificate": 0o644,
    "core_gateway_private_key": 0o640,
    "core_control_certificate": 0o644,
    "core_control_private_key": 0o640,
    "gateway_certificate": 0o644,
    "gateway_private_key": 0o640,
    "gateway_core_certificate": 0o644,
    "gateway_core_private_key": 0o640,
    "host_certificate": 0o644,
    "host_private_key": 0o600,
    "host_core_certificate": 0o644,
    "host_core_private_key": 0o600,
    "mcp_bundle": 0o600,
    "systemd_unit": 0o644,
    "gateway_systemd_unit": 0o644,
    "core_control_systemd_unit": 0o644,
    "audit_retry_systemd_unit": 0o644,
    "audit_retry_timer": 0o644,
    "systemd_target": 0o644,
    "global_deployment_lock_tmpfiles": 0o644,
    # systemd's manager reads EnvironmentFile as root before dropping to
    # flarecore, and host_runtime validates these files as root.
    "core_mcp_env": 0o600,
    "mcp_service_env": 0o600,
    "core_mcp_dropin": 0o644,
}
BOOTSTRAP_TARGET_OWNERS = {
    "lifecycle_agent": (0, 0),
    "runtime_launcher": (0, 0),
    "mcp_runtime_helper": (0, 0),
    # The dedicated lifecycle service runs as flarecore and must read this
    # public-key file; it never receives Core's signing private key.
    "gateway_public_keys": (0, "flarecore"),
    "gateway_config": (0, "flarecore"),
    "host_config": (0, 0),
    "core_config": (0, "flarecore"),
    "transport_ca": (0, 0),
    "core_lease_signing_key": (0, "flarecore"),
    "core_gateway_certificate": (0, 0),
    "core_gateway_private_key": (0, "flarecore"),
    "core_control_certificate": (0, 0),
    "core_control_private_key": (0, "flarecore"),
    "gateway_certificate": (0, 0),
    "gateway_private_key": (0, "flarecore"),
    "gateway_core_certificate": (0, 0),
    "gateway_core_private_key": (0, "flarecore"),
    "host_certificate": (0, 0),
    "host_private_key": (0, 0),
    "host_core_certificate": (0, 0),
    "host_core_private_key": (0, 0),
    "mcp_bundle": (0, 0),
    "systemd_unit": (0, 0),
    "gateway_systemd_unit": (0, 0),
    "core_control_systemd_unit": (0, 0),
    "audit_retry_systemd_unit": (0, 0),
    "audit_retry_timer": (0, 0),
    "systemd_target": (0, 0),
    "global_deployment_lock_tmpfiles": (0, 0),
    "core_mcp_env": (0, 0),
    "mcp_service_env": (0, 0),
    "core_mcp_dropin": (0, 0),
}
BOOTSTRAP_BACKUP_ROOT = "/var/backups/47flare-host-bootstrap"
BOOTSTRAP_TRUST_PATH = "/etc/47flare/host-lifecycle/bootstrap-trust.json"
BOOTSTRAP_APPROVAL_ROOT = "/var/lib/47flare-host-bootstrap/approvals"
GLOBAL_LOCK_TMPFILES_LINE = b"f /run/lock/47flare-plugin-deploy.lock 0640 root flarecore - -\n"
_MANIFEST_ID = re.compile(r"host-bootstrap-[a-z0-9][a-z0-9-]{0,40}\Z")
_REQUEST = re.compile(r"[0-9a-f]{32}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_COMMIT = re.compile(r"[0-9a-f]{40,64}\Z")
_NONCE = re.compile(r"[0-9a-f]{32}\Z")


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
        if not isinstance(approval, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{15,95}", approval):
            raise LifecycleError("host_bootstrap_approval_invalid")
        if not isinstance(request, str) or not _REQUEST.fullmatch(request):
            raise LifecycleError("host_bootstrap_request_invalid")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{15,95}", approval):
            raise LifecycleError("host_bootstrap_approval_invalid")
        return cls(manifest, approval, request)


@dataclass(frozen=True)
class BootstrapManifest:
    """Host-administered manifest. It contains hashes, never target paths."""

    manifest_id: str
    source_commit: str
    target_sha256: Mapping[str, str]
    predecessor_sha256: Mapping[str, tuple[str, ...]]
    signing_key_id: str = ""
    signature: bytes = b""

    def __post_init__(self):
        if not _MANIFEST_ID.fullmatch(self.manifest_id) or not _COMMIT.fullmatch(self.source_commit):
            raise LifecycleError("host_bootstrap_manifest_invalid")
        if not isinstance(self.target_sha256, Mapping) or set(self.target_sha256) != set(BOOTSTRAP_TARGETS):
            raise LifecycleError("host_bootstrap_targets_invalid")
        if not isinstance(self.predecessor_sha256, Mapping) or set(self.predecessor_sha256) != set(BOOTSTRAP_TARGETS):
            raise LifecycleError("host_bootstrap_predecessors_invalid")
        if self.signing_key_id and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", self.signing_key_id):
            raise LifecycleError("host_bootstrap_signing_key_invalid")
        if self.signature and (not isinstance(self.signature, bytes) or len(self.signature) != 64):
            raise LifecycleError("host_bootstrap_signature_invalid")
        for target in BOOTSTRAP_TARGETS:
            if not isinstance(self.target_sha256[target], str) or not _SHA.fullmatch(self.target_sha256[target]):
                raise LifecycleError("host_bootstrap_hash_invalid")
            values = self.predecessor_sha256[target]
            if not isinstance(values, tuple) or len(values) > 8 or any(
                    not isinstance(value, str) or not _SHA.fullmatch(value) for value in values):
                raise LifecycleError("host_bootstrap_predecessor_hash_invalid")
            if len(set(values)) != len(values):
                raise LifecycleError("host_bootstrap_predecessor_hash_invalid")
        object.__setattr__(self, "target_sha256", MappingProxyType(dict(self.target_sha256)))
        object.__setattr__(self, "predecessor_sha256", MappingProxyType({
            key: tuple(self.predecessor_sha256[key]) for key in BOOTSTRAP_TARGETS
        }))

    def signed_bytes(self) -> bytes:
        value = {
            "manifest_id": self.manifest_id,
            "source_commit": self.source_commit,
            "signing_key_id": self.signing_key_id,
            "target_sha256": {key: self.target_sha256[key] for key in sorted(BOOTSTRAP_TARGETS)},
            "predecessor_sha256": {key: list(self.predecessor_sha256[key])
                                   for key in sorted(BOOTSTRAP_TARGETS)},
        }
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class BootstrapApprovalVerifier:
    """Separate admin-provisioner port; never implemented by lifecycle agent."""

    def verify(self, approval_reference: str, manifest: BootstrapManifest,
               request_id: str) -> bool:
        raise NotImplementedError


class FileBootstrapApprovalVerifier(BootstrapApprovalVerifier):
    """Verify a one-request Ed25519 authorization from the fixed admin store."""

    FIELDS = frozenset({"schema", "approval_id", "approval_key_id", "manifest_id",
                        "source_commit", "request_id", "target_sha256", "issued_at",
                        "expires_at", "nonce", "signature"})
    DOMAIN = b"47flare-host-bootstrap-approval-v1\n"

    def __init__(self, trust: "BootstrapTrustStore", *, root: str = BOOTSTRAP_APPROVAL_ROOT,
                 clock=time.time):
        self.trust = trust
        self.root = Path(root)
        self.clock = clock

    def verify(self, approval_reference: str, manifest: BootstrapManifest,
               request_id: str) -> bool:
        if (not isinstance(approval_reference, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{15,95}", approval_reference)
                or not _REQUEST.fullmatch(request_id)):
            return False
        path = self.root / (approval_reference + ".json")
        try:
            cursor = Path(path.anchor)
            for part in self.root.parts[1:-1]:
                cursor /= part
                parent = cursor.stat(follow_symlinks=False)
                if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
                        or stat.S_IMODE(parent.st_mode) & 0o022):
                    return False
            info_root = self.root.stat(follow_symlinks=False)
            if (not stat.S_ISDIR(info_root.st_mode) or info_root.st_uid != 0
                    or stat.S_IMODE(info_root.st_mode) != 0o700):
                return False
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 8192):
                    return False
                raw = os.read(fd, info.st_size + 1)
            finally:
                os.close(fd)
            value = json.loads(raw.decode("ascii"), object_pairs_hook=self._no_duplicate_pairs)
            if not isinstance(value, dict) or set(value) != self.FIELDS:
                return False
            signature_text = value.pop("signature")
            if not isinstance(signature_text, str) or not re.fullmatch(r"[A-Za-z0-9_-]{86}", signature_text):
                return False
            signature = base64.urlsafe_b64decode(signature_text + "==")
            if base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != signature_text:
                return False
            now = int(self.clock())
            if (type(value["schema"]) is not int or value["schema"] != 1
                    or value["approval_id"] != approval_reference
                    or value["manifest_id"] != manifest.manifest_id
                    or value["source_commit"] != manifest.source_commit
                    or value["request_id"] != request_id
                    or value["target_sha256"] != dict(manifest.target_sha256)
                    or not isinstance(value["approval_key_id"], str)
                    or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", value["approval_key_id"])
                    or type(value["issued_at"]) is not int or type(value["expires_at"]) is not int
                    or value["issued_at"] > now + 30 or value["expires_at"] < now
                    or value["expires_at"] <= value["issued_at"]
                    or value["expires_at"] - value["issued_at"] > 900
                    or not isinstance(value["nonce"], str) or not _NONCE.fullmatch(value["nonce"])):
                return False
            message = self.DOMAIN + json.dumps(
                value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            return self.trust.verify_approval(value["approval_key_id"], signature, message)
        except Exception:
            return False

    @staticmethod
    def _no_duplicate_pairs(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate_key")
            value[key] = item
        return value


class BootstrapArtifactReader:
    """Reads a pinned package from an admin-owned local artifact store."""

    def read(self, manifest_id: str, target_id: str) -> bytes:
        raise NotImplementedError


class BootstrapTrustStore:
    """Independent, root-owned public keys for the first administrative install."""

    def __init__(self, keys: Mapping[str, bytes], approval_keys: Mapping[str, bytes] | None = None):
        if not isinstance(keys, Mapping) or not keys:
            raise LifecycleError("host_bootstrap_trust_invalid")
        checked = {}
        for key_id, key in keys.items():
            if (not isinstance(key_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", key_id)
                    or not isinstance(key, bytes) or len(key) != 32):
                raise LifecycleError("host_bootstrap_trust_invalid")
            checked[key_id] = bytes(key)
        self._keys = checked
        approval_keys = approval_keys if approval_keys is not None else {}
        if not isinstance(approval_keys, Mapping):
            raise LifecycleError("host_bootstrap_trust_invalid")
        checked_approval = {}
        for key_id, key in approval_keys.items():
            if (not isinstance(key_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", key_id)
                    or not isinstance(key, bytes) or len(key) != 32):
                raise LifecycleError("host_bootstrap_trust_invalid")
            checked_approval[key_id] = bytes(key)
        if (set(checked) & set(checked_approval)
                or set(checked.values()) & set(checked_approval.values())):
            raise LifecycleError("host_bootstrap_trust_roles_must_be_separate")
        self._approval_keys = checked_approval

    @classmethod
    def from_host(cls) -> "BootstrapTrustStore":
        """Load only the pre-provisioned root trust file at its fixed path."""
        path = Path(BOOTSTRAP_TRUST_PATH)
        try:
            cursor = Path(path.anchor)
            for part in path.parent.parts[1:]:
                cursor /= part
                parent_info = cursor.stat(follow_symlinks=False)
                if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0
                        or stat.S_IMODE(parent_info.st_mode) & 0o022):
                    raise LifecycleError("host_bootstrap_trust_invalid")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 8192):
                    raise LifecycleError("host_bootstrap_trust_invalid")
                raw = os.read(fd, info.st_size + 1)
            finally:
                os.close(fd)
            value = json.loads(raw.decode("ascii"), object_pairs_hook=
                                FileBootstrapApprovalVerifier._no_duplicate_pairs)
            if (not isinstance(value, dict) or set(value) != {"manifest_keys", "approval_keys"}
                    or not isinstance(value["manifest_keys"], dict)
                    or not value["manifest_keys"] or not isinstance(value["approval_keys"], dict)
                    or not value["approval_keys"]):
                raise LifecycleError("host_bootstrap_trust_invalid")
            def decode_keys(rows):
                keys = {}
                for key_id, encoded in rows.items():
                    if not isinstance(encoded, str):
                        raise LifecycleError("host_bootstrap_trust_invalid")
                    key = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
                    if base64.urlsafe_b64encode(key).decode("ascii").rstrip("=") != encoded:
                        raise LifecycleError("host_bootstrap_trust_invalid")
                    keys[key_id] = key
                return keys
            return cls(decode_keys(value["manifest_keys"]), decode_keys(value["approval_keys"]))
        except LifecycleError:
            raise
        except Exception:
            raise LifecycleError("host_bootstrap_trust_unavailable") from None

    def verify(self, key_id: str, signature: bytes, message: bytes) -> bool:
        return self._verify_key(self._keys, key_id, signature, message)

    def verify_approval(self, key_id: str, signature: bytes, message: bytes) -> bool:
        return self._verify_key(self._approval_keys, key_id, signature, message)

    @staticmethod
    def _verify_key(keys, key_id: str, signature: bytes, message: bytes) -> bool:
        key = keys.get(key_id)
        if key is None or not isinstance(signature, bytes) or len(signature) != 64:
            return False
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            return True
        except Exception:
            return False


class BootstrapPackageReader:
    """Reads only a fixed manifest ID and fixed target IDs from one private root."""

    _ROOT = "/var/lib/47flare-host-bootstrap/packages"

    def read_manifest(self, manifest_id: str) -> BootstrapManifest:
        if manifest_id != "host-bootstrap-v1-2026-12":
            raise LifecycleError("host_bootstrap_artifact_not_approved")
        package = Path(self._ROOT) / manifest_id
        path = package / "manifest.json"
        try:
            root = Path(self._ROOT)
            cursor = Path(root.anchor)
            for part in root.parts[1:]:
                cursor /= part
                info_dir = cursor.stat(follow_symlinks=False)
                if (not stat.S_ISDIR(info_dir.st_mode) or info_dir.st_uid != 0
                        or stat.S_IMODE(info_dir.st_mode) & 0o022):
                    raise LifecycleError("host_bootstrap_artifact_invalid")
            for directory in (root, package):
                info_dir = directory.stat(follow_symlinks=False)
                if (not stat.S_ISDIR(info_dir.st_mode) or info_dir.st_uid != 0
                        or stat.S_IMODE(info_dir.st_mode) != 0o700):
                    raise LifecycleError("host_bootstrap_artifact_invalid")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 8192):
                    raise LifecycleError("host_bootstrap_artifact_invalid")
                raw = os.read(fd, info.st_size + 1)
            finally:
                os.close(fd)
            def no_duplicates(pairs):
                result = {}
                for key, item in pairs:
                    if key in result:
                        raise ValueError("duplicate_key")
                    result[key] = item
                return result
            value = json.loads(raw.decode("ascii"), object_pairs_hook=no_duplicates)
            if not isinstance(value, dict) or set(value) != {
                    "manifest_id", "source_commit", "target_sha256", "predecessor_sha256",
                    "signing_key_id", "signature"}:
                raise LifecycleError("host_bootstrap_manifest_invalid")
            encoded = value["signature"]
            if not isinstance(encoded, str):
                raise LifecycleError("host_bootstrap_manifest_invalid")
            signature = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
            if base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != encoded:
                raise LifecycleError("host_bootstrap_manifest_invalid")
            predecessors = value["predecessor_sha256"]
            if not isinstance(predecessors, dict):
                raise LifecycleError("host_bootstrap_manifest_invalid")
            return BootstrapManifest(
                manifest_id=value["manifest_id"], source_commit=value["source_commit"],
                target_sha256=value["target_sha256"],
                predecessor_sha256={key: tuple(rows) for key, rows in predecessors.items()},
                signing_key_id=value["signing_key_id"], signature=signature)
        except LifecycleError:
            raise
        except Exception:
            raise LifecycleError("host_bootstrap_manifest_unavailable") from None

    def read(self, manifest_id: str, target_id: str) -> bytes:
        if manifest_id not in {"host-bootstrap-v1-2026-12"} or target_id not in BOOTSTRAP_TARGETS:
            raise LifecycleError("host_bootstrap_artifact_not_approved")
        # File paths are derived only from closed identifiers, never request data.
        import os
        import stat
        from pathlib import Path
        root = Path(self._ROOT)
        try:
            cursor = Path(root.anchor)
            for part in root.parent.parts[1:]:
                cursor /= part
                parent_info = cursor.stat(follow_symlinks=False)
                if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0
                        or stat.S_IMODE(parent_info.st_mode) & 0o022):
                    raise LifecycleError("host_bootstrap_artifact_store_invalid")
            root_info = root.stat(follow_symlinks=False)
            if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != 0
                    or stat.S_IMODE(root_info.st_mode) != 0o700):
                raise LifecycleError("host_bootstrap_artifact_store_invalid")
            package = root / manifest_id
            package_info = package.stat(follow_symlinks=False)
            if (not stat.S_ISDIR(package_info.st_mode) or package_info.st_uid != 0
                    or stat.S_IMODE(package_info.st_mode) != 0o700):
                raise LifecycleError("host_bootstrap_artifact_invalid")
            path = package / f"{target_id}.bin"
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(path, flags)
            try:
                info = os.fstat(fd)
                max_size = (100 * 1024 * 1024 if target_id == "mcp_bundle"
                            else 8 * 1024 * 1024)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > max_size):
                    raise LifecycleError("host_bootstrap_artifact_invalid")
                chunks = []
                remaining = info.st_size
                while remaining:
                    chunk = os.read(fd, min(65536, remaining))
                    if not chunk:
                        raise LifecycleError("host_bootstrap_artifact_invalid")
                    chunks.append(chunk)
                    remaining -= len(chunk)
                return b"".join(chunks)
            finally:
                os.close(fd)
        except LifecycleError:
            raise
        except OSError:
            raise LifecycleError("host_bootstrap_artifact_unavailable") from None
