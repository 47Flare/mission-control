import unittest
from contextlib import nullcontext
from unittest.mock import call, patch

from deploy.mcp import host_runtime


class HostRuntimeConfigTests(unittest.TestCase):
    @patch("deploy.mcp.host_runtime._run")
    @patch("deploy.mcp.host_runtime._atomic_write")
    @patch("deploy.mcp.host_runtime._state_backup", return_value="mcp-host-20261130T000000Z-0123abcd")
    @patch("deploy.mcp.host_runtime._regular_or_absent", return_value=False)
    @patch("deploy.mcp.host_runtime._http_status", side_effect=[200, 200, 200])
    @patch("deploy.mcp.host_runtime._lock", return_value=nullcontext())
    @patch("deploy.mcp.host_runtime._require_root")
    def test_configure_probes_core_through_public_https_origin(
            self, _root, _lock, http_status, _absent, _backup, _write, _run):
        backup_id = host_runtime.configure()

        self.assertEqual(backup_id, "mcp-host-20261130T000000Z-0123abcd")
        self.assertEqual(http_status.call_args_list, [
            call(host_runtime.PUBLIC_CORE_HEALTH),
            call(host_runtime.PUBLIC_CORE_HEALTH),
            call(host_runtime.PUBLIC_OAUTH_DISCOVERY),
        ])

    def test_configure_rolls_back_and_reports_only_sanitized_discovery_status(self):
        with patch("deploy.mcp.host_runtime._require_root"), \
                patch("deploy.mcp.host_runtime._lock", return_value=nullcontext()), \
                patch("deploy.mcp.host_runtime._http_status", side_effect=[200, 200, 404]), \
                patch("deploy.mcp.host_runtime._regular_or_absent", return_value=False), \
                patch("deploy.mcp.host_runtime._state_backup",
                      return_value="mcp-host-20261130T000000Z-0123abcd"), \
                patch("deploy.mcp.host_runtime._atomic_write"), \
                patch("deploy.mcp.host_runtime._restore_config") as restore, \
                patch("deploy.mcp.host_runtime._run"):
            with self.assertRaisesRegex(
                    host_runtime.OperationError, "oauth_discovery_after_config_http_404"):
                host_runtime.configure()

        restore.assert_called_once_with("mcp-host-20261130T000000Z-0123abcd")


if __name__ == "__main__":
    unittest.main()
