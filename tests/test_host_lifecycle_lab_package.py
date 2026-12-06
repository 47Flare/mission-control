import unittest

from deploy.host_lifecycle.mcp_adapter import (
    MCP_030_BUNDLE_SHA256,
    MCP_030_RELEASE,
    MCP_M2_PREDECESSOR,
    MCP_M2_WHEEL_SHA256,
)
from dev.build_host_lifecycle_lab_package import (
    _lab_core_operations,
    _lab_mcp_service_environment,
)


class HostLifecycleLabPackageTests(unittest.TestCase):
    def test_core_allowlist_contains_exact_m3_and_m2_lifecycle_operations(self):
        operations = _lab_core_operations()
        by_key = {
            (item["action"], item["release_id"]): item
            for item in operations
        }
        self.assertEqual(len(by_key), len(operations))
        self.assertEqual(set(by_key), {
            ("install", MCP_030_RELEASE),
            ("verify", MCP_030_RELEASE),
            ("rollback", MCP_M2_PREDECESSOR),
            ("verify", MCP_M2_PREDECESSOR),
            ("rollback", "mcp-empty"),
            ("verify", "mcp-empty"),
            ("recover", MCP_030_RELEASE),
        })
        self.assertEqual(by_key[("install", MCP_030_RELEASE)]["artifact_sha256"],
                         MCP_030_BUNDLE_SHA256)
        self.assertEqual(by_key[("rollback", MCP_M2_PREDECESSOR)]["artifact_sha256"],
                         MCP_M2_WHEEL_SHA256)
        self.assertEqual(by_key[("verify", MCP_M2_PREDECESSOR)]["artifact_sha256"],
                         MCP_M2_WHEEL_SHA256)

    def test_mcp_service_binds_only_to_loopback_in_the_lab_package(self):
        payload = _lab_mcp_service_environment("synthetic-secret-value" + "x" * 32)
        self.assertIn(b"MCP_BIND_HOST=127.0.0.1\n", payload)
        self.assertIn(b"MCP_BIND_PORT=18771\n", payload)
        self.assertNotIn(b"192.168.1.100", payload)
        self.assertNotIn(b"MCP_BIND_HOST=0.0.0.0", payload)


if __name__ == "__main__":
    unittest.main()
