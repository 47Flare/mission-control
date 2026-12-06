import unittest
import os
import json
import base64
import tempfile
from pathlib import Path

from deploy.host_lifecycle.bootstrap_contract import (
    BOOTSTRAP_TARGETS,
    BootstrapIntent,
    BootstrapManifest,
    BootstrapTrustStore,
    FileBootstrapApprovalVerifier,
)
from deploy.host_lifecycle.service import LifecycleError


class BootstrapContractTests(unittest.TestCase):
    def setUp(self):
        self.manifest = BootstrapManifest(
            manifest_id="host-bootstrap-v1-2026-12",
            source_commit="a" * 40,
            target_sha256={key: "b" * 64 for key in BOOTSTRAP_TARGETS},
            predecessor_sha256={key: ("c" * 64,) for key in BOOTSTRAP_TARGETS},
        )

    def test_initial_bootstrap_intent_has_no_paths_commands_or_urls(self):
        intent = BootstrapIntent.parse({
            "manifest_id": self.manifest.manifest_id,
            "approval_reference": "admin-approval-20261205",
            "request_id": "d" * 32,
        })
        self.assertEqual(intent.manifest_id, self.manifest.manifest_id)
        for forbidden in ({"path": "/tmp/helper"}, {"command": "install"},
                          {"url": "https://example.invalid/helper"}):
            with self.subTest(forbidden=forbidden):
                value = {"manifest_id": self.manifest.manifest_id,
                         "approval_reference": "admin-approval-20261205", "request_id": "d" * 32,
                         **forbidden}
                with self.assertRaisesRegex(LifecycleError, "host_bootstrap_intent_invalid"):
                    BootstrapIntent.parse(value)

    def test_bootstrap_manifest_accepts_fixed_target_ids_only(self):
        from deploy.host_lifecycle.bootstrap_contract import BOOTSTRAP_TARGETS
        self.assertEqual(set(self.manifest.target_sha256), set(BOOTSTRAP_TARGETS))
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_targets_invalid"):
            BootstrapManifest(
                manifest_id="host-bootstrap-v1-2026-12", source_commit="a" * 40,
                target_sha256={**self.manifest.target_sha256, "/tmp/evil": "d" * 64},
                predecessor_sha256=self.manifest.predecessor_sha256)


@unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
                     "approval store verifies root-owned file contract")
class FileApprovalVerifierTests(unittest.TestCase):
    def test_verifies_signature_time_manifest_target_and_request_binding(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with tempfile.TemporaryDirectory(dir="/root") as temp:
            root = Path(temp) / "approvals"
            root.mkdir(mode=0o700)
            os.chown(root, 0, 0)
            manifest_private = Ed25519PrivateKey.generate()
            approval_private = Ed25519PrivateKey.generate()
            def public(private):
                return private.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw)
            trust = BootstrapTrustStore({"manifest-1": public(manifest_private)},
                                        {"approval-1": public(approval_private)})
            target_hashes = {key: "b" * 64 for key in BOOTSTRAP_TARGETS}
            manifest = BootstrapManifest(
                manifest_id="host-bootstrap-v1-2026-12", source_commit="a" * 40,
                target_sha256=target_hashes,
                predecessor_sha256={key: () for key in BOOTSTRAP_TARGETS},
                signing_key_id="manifest-1")
            approval_id = "admin-approval-20261205"
            record = {
                "schema": 1, "approval_id": approval_id, "approval_key_id": "approval-1",
                "manifest_id": manifest.manifest_id, "source_commit": manifest.source_commit,
                "request_id": "d" * 32, "target_sha256": target_hashes,
                "issued_at": 950, "expires_at": 1050, "nonce": "e" * 32,
            }
            message = FileBootstrapApprovalVerifier.DOMAIN + json.dumps(
                record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            signature = approval_private.sign(message)
            record["signature"] = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
            path = root / (approval_id + ".json")
            path.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")), encoding="ascii")
            os.chown(path, 0, 0)
            path.chmod(0o600)
            verifier = FileBootstrapApprovalVerifier(trust, root=str(root), clock=lambda: 1000)
            self.assertTrue(verifier.verify(approval_id, manifest, "d" * 32))
            self.assertFalse(verifier.verify(approval_id, manifest, "f" * 32))
            verifier.clock = lambda: 2000
            self.assertFalse(verifier.verify(approval_id, manifest, "d" * 32))

            # A signed approval for a different manifest hash map is not valid
            # for the package, even when its ID and request are otherwise equal.
            verifier.clock = lambda: 1000
            changed = dict(record)
            changed.pop("signature")
            changed["schema"] = True
            schema_message = FileBootstrapApprovalVerifier.DOMAIN + json.dumps(
                changed, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            changed["signature"] = base64.urlsafe_b64encode(
                approval_private.sign(schema_message)).decode("ascii").rstrip("=")
            path.write_text(json.dumps(changed, sort_keys=True, separators=(",", ":")), encoding="ascii")
            self.assertFalse(verifier.verify(approval_id, manifest, "d" * 32))

            changed = dict(record)
            changed.pop("signature")
            changed["target_sha256"] = {key: "c" * 64 for key in BOOTSTRAP_TARGETS}
            changed_message = FileBootstrapApprovalVerifier.DOMAIN + json.dumps(
                changed, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            changed["signature"] = base64.urlsafe_b64encode(
                approval_private.sign(changed_message)).decode("ascii").rstrip("=")
            path.write_text(json.dumps(changed, sort_keys=True, separators=(",", ":")), encoding="ascii")
            self.assertFalse(verifier.verify(approval_id, manifest, "d" * 32))

            changed["signature"] = "A" * 86
            path.write_text(json.dumps(changed, sort_keys=True, separators=(",", ":")), encoding="ascii")
            self.assertFalse(verifier.verify(approval_id, manifest, "d" * 32))

    def test_manifest_and_approval_key_roles_cannot_share_key_or_id(self):
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_trust_roles_must_be_separate"):
            BootstrapTrustStore({"same": b"a" * 32}, {"same": b"b" * 32})


if __name__ == "__main__":
    unittest.main()
