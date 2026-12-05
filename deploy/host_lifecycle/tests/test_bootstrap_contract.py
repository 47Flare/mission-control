import unittest

from deploy.host_lifecycle.bootstrap_contract import (
    BOOTSTRAP_TARGETS,
    BootstrapIntent,
    BootstrapManifest,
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
            "approval_reference": "A" * 20,
            "request_id": "d" * 32,
        })
        self.assertEqual(intent.manifest_id, self.manifest.manifest_id)
        for forbidden in ({"path": "/tmp/helper"}, {"command": "install"},
                          {"url": "https://example.invalid/helper"}):
            with self.subTest(forbidden=forbidden):
                value = {"manifest_id": self.manifest.manifest_id,
                         "approval_reference": "A" * 20, "request_id": "d" * 32,
                         **forbidden}
                with self.assertRaisesRegex(LifecycleError, "host_bootstrap_intent_invalid"):
                    BootstrapIntent.parse(value)

    def test_bootstrap_manifest_accepts_fixed_target_ids_only(self):
        self.assertEqual(set(self.manifest.target_sha256), {
            "lifecycle_agent", "gateway_public_keys", "systemd_unit"})
        with self.assertRaisesRegex(LifecycleError, "host_bootstrap_targets_invalid"):
            BootstrapManifest(
                manifest_id="host-bootstrap-v1-2026-12", source_commit="a" * 40,
                target_sha256={**self.manifest.target_sha256, "/tmp/evil": "d" * 64},
                predecessor_sha256=self.manifest.predecessor_sha256)


if __name__ == "__main__":
    unittest.main()
