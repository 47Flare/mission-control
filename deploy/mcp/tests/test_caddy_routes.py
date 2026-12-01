import unittest

from deploy.mcp.caddy_routes import (
    MARKER, OAUTH_DIAGNOSTIC_MARKER, RouteUpdateError, additions,
    oauth_diagnostic_additions, patched_text,
)


def site(host):
    return f"""{host} {{
        encode zstd gzip
        @gateway_demo path /dashboard/api/demo/*
        handle @gateway_demo {{
            reverse_proxy 192.168.1.100:18770
        }}
        handle {{
            reverse_proxy 192.168.1.100:18770 {{
                header_up -Authorization
            }}
        }}
    }}
"""


class CaddyRoutesTests(unittest.TestCase):
    def test_mc_mcp_handler_is_inserted_before_auth_stripping_fallback(self):
        original = site("mc.47flare.com")
        updated = patched_text("mc.47flare.com", original)
        self.assertLess(updated.index("@mcp_resource"), updated.index("handle {"))
        self.assertIn("reverse_proxy 192.168.1.100:18771", updated)
        self.assertIn("header_up Host {http.request.host}", updated)
        self.assertIn("header_up X-Forwarded-Proto https", updated)
        self.assertEqual(patched_text("mc.47flare.com", updated), updated)

    def test_core_mcp_internal_handlers_are_narrow_and_idempotent(self):
        original = site("core.47flare.com")
        updated = patched_text("core.47flare.com", original)
        self.assertIn("/oauth/introspect /oauth/mcp/v1/tools/*", updated)
        self.assertEqual(updated.count("handle @mcp_core"), 1)
        self.assertNotIn(OAUTH_DIAGNOSTIC_MARKER, updated)
        self.assertEqual(patched_text("core.47flare.com", updated), updated)

    def test_oauth_diagnostics_log_only_oauth_status_and_sanitized_core_headers(self):
        updated = patched_text("mc.47flare.com", site("mc.47flare.com"))
        self.assertIn("@oauth_diagnostics path /oauth/authorize /oauth/token", updated)
        self.assertIn("@not_oauth_diagnostics not path /oauth/authorize /oauth/token", updated)
        self.assertIn("log_skip @not_oauth_diagnostics", updated)
        self.assertIn("request>uri replace \"/oauth-endpoint\"", updated)
        self.assertIn("log_append @oauth_diagnostics <oauth_path {http.request.uri.path}", updated)
        self.assertIn("request>headers delete", updated)
        self.assertIn("resp_headers delete", updated)
        self.assertIn("oauth_flow_id {http.response.header.X-47Flare-Correlation-ID}", updated)
        self.assertIn("oauth_redirect_target {http.response.header.X-47Flare-OAuth-Redirect-Target}", updated)
        self.assertIn("oauth_query_keys {http.response.header.X-47Flare-OAuth-Query-Keys}", updated)
        self.assertEqual(updated.count("        log {"), 1)
        self.assertNotIn("        log\n", updated)
        self.assertNotIn("Location", updated)
        self.assertEqual(patched_text("mc.47flare.com", updated), updated)

    def test_diagnostics_are_separate_from_existing_route_marker(self):
        route_only = site("mc.47flare.com").replace(
            "        handle {\n            reverse_proxy 192.168.1.100:18770 {",
            additions("mc.47flare.com") +
            "        handle {\n            reverse_proxy 192.168.1.100:18770 {", 1)
        self.assertIn(MARKER, route_only)
        self.assertNotIn(OAUTH_DIAGNOSTIC_MARKER, route_only)
        updated = patched_text("mc.47flare.com", route_only)
        self.assertIn(OAUTH_DIAGNOSTIC_MARKER, updated)
        self.assertEqual(patched_text("mc.47flare.com", updated), updated)
        self.assertEqual(updated.count("handle @mcp_resource"), 1)

    def test_diagnostics_block_is_host_scoped_and_conflicts_fail_closed(self):
        self.assertEqual(oauth_diagnostic_additions("core.47flare.com"), "")
        malformed = site("mc.47flare.com") + (
            f"\n{OAUTH_DIAGNOSTIC_MARKER} BEGIN\nwrong\n")
        with self.assertRaises(RouteUpdateError):
            patched_text("mc.47flare.com", malformed)
        preconfigured_logging = site("mc.47flare.com").replace(
            "        encode zstd gzip",
            "        log\n        encode zstd gzip", 1)
        with self.assertRaisesRegex(RouteUpdateError, "caddy_access_logging_already_configured"):
            patched_text("mc.47flare.com", preconfigured_logging)

    def test_preserves_crlf_used_by_active_caddy_sites(self):
        original = site("mc.47flare.com").replace("\n", "\r\n")
        updated = patched_text("mc.47flare.com", original)
        self.assertIn("\r\n", updated)
        self.assertNotIn("\n", updated.replace("\r\n", ""))
        self.assertEqual(patched_text("mc.47flare.com", updated), updated)

    def test_rejects_unapproved_site_or_missing_fallback(self):
        with self.assertRaises(RouteUpdateError):
            patched_text("unapproved.example", site("unapproved.example"))
        with self.assertRaises(RouteUpdateError):
            patched_text("mc.47flare.com", "mc.47flare.com {\n}\n")

    def test_rejects_conflicting_marker(self):
        original = site("mc.47flare.com") + f"\n{MARKER} BEGIN\nwrong\n"
        with self.assertRaises(RouteUpdateError):
            patched_text("mc.47flare.com", original)


if __name__ == "__main__":
    unittest.main()
