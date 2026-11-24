import unittest

from types import SimpleNamespace

from core.standalone_proxy import (TrustedHttpsProxy, create_profile_app,
                                   resolve_trusted_proxy)


class StandaloneProxyBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def app(environ, start_response):
            self.calls.append(environ.copy())
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"ok"]

        self.proxy = TrustedHttpsProxy(
            app, trusted_addresses={"192.0.2.10"}, public_host="core.47flare.com")

    def request(self, **overrides):
        environ = {
            "REMOTE_ADDR": "192.0.2.10",
            "HTTP_HOST": "core.47flare.com",
            "HTTP_X_FORWARDED_PROTO": "https",
            "HTTP_X_FORWARDED_FOR": "198.51.100.25",
            "wsgi.url_scheme": "http",
        }
        environ.update(overrides)
        captured = {}

        def start_response(status, headers):
            captured["status"] = status
            captured["headers"] = dict(headers)

        body = b"".join(self.proxy(environ, start_response))
        return captured, body

    def test_untrusted_peer_is_denied_before_application(self):
        result, body = self.request(REMOTE_ADDR="192.0.2.99")
        self.assertTrue(result["status"].startswith("403"))
        self.assertEqual(body, b"Forbidden\n")
        self.assertEqual(self.calls, [])

    def test_http_scheme_is_denied(self):
        result, _ = self.request(HTTP_X_FORWARDED_PROTO="http")
        self.assertTrue(result["status"].startswith("400"))
        self.assertEqual(self.calls, [])

    def test_wrong_host_is_denied(self):
        result, _ = self.request(HTTP_HOST="47flare.com")
        self.assertTrue(result["status"].startswith("421"))
        self.assertEqual(self.calls, [])

    def test_valid_proxy_request_uses_https_and_client_ip(self):
        result, body = self.request(
            HTTP_X_FORWARDED_FOR="192.0.2.77, 198.51.100.25",
            HTTP_X_FORWARDED_HOST="core.47flare.com",
            HTTP_X_FORWARDED_PORT="443",
            HTTP_X_FORWARDED_PREFIX="/unexpected",
        )
        self.assertEqual(result["status"], "200 OK")
        self.assertEqual(body, b"ok")
        request = self.calls[0]
        self.assertEqual(request["wsgi.url_scheme"], "https")
        self.assertEqual(request["HTTPS"], "on")
        self.assertEqual(request["REMOTE_ADDR"], "198.51.100.25")
        self.assertNotIn("HTTP_X_FORWARDED_HOST", request)
        self.assertNotIn("HTTP_X_FORWARDED_PORT", request)
        self.assertNotIn("HTTP_X_FORWARDED_PREFIX", request)

    def test_malformed_forwarded_client_ip_is_denied(self):
        result, _ = self.request(HTTP_X_FORWARDED_FOR="not-an-ip")
        self.assertTrue(result["status"].startswith("400"))
        self.assertEqual(self.calls, [])

    def test_proxy_hostname_must_resolve(self):
        self.assertEqual(resolve_trusted_proxy("192.0.2.10"), frozenset({"192.0.2.10"}))
        with self.assertRaisesRegex(ValueError, "trusted_proxy_required"):
            resolve_trusted_proxy("")

    def test_lan_profile_preserves_existing_cookie_policy(self):
        app = SimpleNamespace(config={"SESSION_COOKIE_SECURE": False}, wsgi_app=lambda *_: None)
        result = create_profile_app(lambda _root: app, {"FLAREBO_STANDALONE_PROFILE": "lan-http"})
        self.assertIs(result, app)
        self.assertIs(result.config["SESSION_COOKIE_SECURE"], False)

    def test_proxy_profile_sets_secure_cookie_and_wraps_application(self):
        inner = lambda *_: None
        app = SimpleNamespace(config={"SESSION_COOKIE_SECURE": False}, wsgi_app=inner)
        result = create_profile_app(lambda _root: app, {
            "FLAREBO_STANDALONE_PROFILE": "proxy-https",
            "FLAREBO_STANDALONE_TRUSTED_PROXY": "192.0.2.10",
            "FLAREBO_STANDALONE_PUBLIC_HOST": "core.47flare.com",
            "FLAREBO_STANDALONE_PUBLIC_COMPAT_HOSTS": "mc.47flare.com",
        })
        self.assertIs(result, app)
        self.assertIs(result.config["SESSION_COOKIE_SECURE"], True)
        self.assertIsInstance(result.wsgi_app, TrustedHttpsProxy)
        self.assertIs(result.wsgi_app.app, inner)
        self.assertEqual(result.wsgi_app.public_hosts,
                         frozenset({"core.47flare.com", "mc.47flare.com"}))

    def test_proxy_profile_accepts_only_explicit_compatibility_hosts(self):
        proxy = TrustedHttpsProxy(
            self.proxy.app, trusted_addresses={"192.0.2.10"},
            public_host="mc.47flare.com", public_hosts=("core.47flare.com",))
        result = {}

        def start_response(status, _headers):
            result["status"] = status

        base = {"REMOTE_ADDR": "192.0.2.10", "HTTP_X_FORWARDED_PROTO": "https",
                "HTTP_X_FORWARDED_FOR": "198.51.100.20", "wsgi.url_scheme": "http"}
        for host in ("mc.47flare.com", "mc.47flare.com:443",
                     "core.47flare.com", "core.47flare.com:443"):
            proxy({**base, "HTTP_HOST": host}, start_response)
            self.assertEqual(result["status"], "200 OK")
        before = len(self.calls)
        for host in ("47flare.com", "evil.example", "core.47flare.com.evil.example"):
            proxy({**base, "HTTP_HOST": host}, start_response)
            self.assertTrue(result["status"].startswith("421"))
        self.assertEqual(len(self.calls), before)

    def test_unknown_profile_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "explicit supported profile"):
            create_profile_app(lambda _root: None, {"FLAREBO_STANDALONE_PROFILE": ""})


if __name__ == "__main__":
    unittest.main()
