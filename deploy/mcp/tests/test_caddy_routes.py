import unittest

from deploy.mcp.caddy_routes import MARKER, RouteUpdateError, additions, patched_text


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
        self.assertEqual(patched_text("core.47flare.com", updated), updated)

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
