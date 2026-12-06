import unittest
from contextlib import nullcontext
from unittest.mock import call, patch

from deploy.mcp import host_runtime


class HostRuntimeConfigTests(unittest.TestCase):
    def test_oauth_discovery_preflight_is_fixed_for_public_and_loopback_hosts(self):
        self.assertEqual(host_runtime._oauth_discovery_url("192.168.1.100"),
                         host_runtime.PUBLIC_OAUTH_DISCOVERY)
        self.assertEqual(host_runtime._oauth_discovery_url("127.0.0.1"),
                         host_runtime.LOCAL_CORE_OAUTH_DISCOVERY)
        with self.assertRaisesRegex(host_runtime.OperationError,
                                    "mcp_runtime_config_contract_invalid"):
            host_runtime._oauth_discovery_url("0.0.0.0")

    def test_validate_runtime_config_accepts_only_the_two_fixed_bind_addresses(self):
        core = {
            "CORE_EXTERNAL_OAUTH_ISSUER": "https://mc.47flare.com",
            "CORE_MCP_RESOURCE_URI": "https://mc.47flare.com/mcp",
            "CORE_MCP_INTROSPECTION_SECRET": "synthetic-secret-value-long-enough",
        }
        mcp = {
            "MCP_PUBLIC_URL": "https://mc.47flare.com",
            "MCP_CORE_URL": "https://core.47flare.com",
            "MCP_OAUTH_ISSUER": "https://mc.47flare.com",
            "MCP_INTROSPECTION_SECRET": "synthetic-secret-value-long-enough",
            "MCP_BIND_HOST": "127.0.0.1",
            "MCP_BIND_PORT": "18771",
        }
        for bind_host in ("192.168.1.100", "127.0.0.1"):
            mcp["MCP_BIND_HOST"] = bind_host
            with patch("deploy.mcp.host_runtime._read_env_file", side_effect=[core, mcp]):
                self.assertEqual(host_runtime._validate_runtime_config(), bind_host)

        mcp["MCP_BIND_HOST"] = "0.0.0.0"
        with patch("deploy.mcp.host_runtime._read_env_file", side_effect=[core, mcp]):
            with self.assertRaisesRegex(host_runtime.OperationError,
                                        "mcp_runtime_config_contract_invalid"):
                host_runtime._validate_runtime_config()

    @patch("deploy.mcp.host_runtime.time.sleep")
    @patch("deploy.mcp.host_runtime._http_status", side_effect=[503, 0, 200])
    def test_wait_retries_transient_proxy_and_startup_failures(self, http_status, sleep):
        self.assertEqual(host_runtime._wait_http_status(
            host_runtime.PUBLIC_CORE_HEALTH, 200, attempts=5, interval=0.25), 200)
        self.assertEqual(http_status.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    @patch("deploy.mcp.host_runtime.time.sleep")
    @patch("deploy.mcp.host_runtime._http_status", side_effect=[404, 200])
    def test_wait_fails_fast_on_stable_not_found(self, http_status, sleep):
        self.assertEqual(host_runtime._wait_http_status(
            host_runtime.PUBLIC_OAUTH_DISCOVERY, 200, attempts=5), 404)
        http_status.assert_called_once_with(host_runtime.PUBLIC_OAUTH_DISCOVERY)
        sleep.assert_not_called()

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
