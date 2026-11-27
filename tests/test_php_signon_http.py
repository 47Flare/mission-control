"""HTTP regression tests for SignonScript with an active phpMyAdmin session."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
ROUTER = ROOT / "tests" / "php_signon_http_router.php"
PHP = os.environ.get("PHP_BINARY") or shutil.which("php")


@unittest.skipUnless(PHP and Path(PHP).is_file(), "PHP CLI not installed; set PHP_BINARY")
class PhpSignonHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT / "devdata").mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix="php-signon-http-", dir=ROOT / "devdata")
        cls.session_path = Path(cls.temp.name) / "sessions"
        cls.atlas_session_path = Path(cls.temp.name) / "atlas-sessions"
        cls.session_path.mkdir()
        cls.atlas_session_path.mkdir()
        cls.session_path.chmod(0o700)
        cls.atlas_session_path.chmod(0o700)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        env = os.environ.copy()
        env["SQL_MANAGER_PMA_TEST_SESSION_PATH"] = str(cls.session_path)
        env["SQL_MANAGER_PMA_TEST_ATLAS_SESSION_PATH"] = str(cls.atlas_session_path)
        cls.server = subprocess.Popen(
            [PHP, "-S", f"127.0.0.1:{cls.port}", str(ROUTER)],
            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if cls.server.poll() is not None:
                raise RuntimeError("PHP built-in server exited before test startup")
            try:
                connection = HTTPConnection("127.0.0.1", cls.port, timeout=0.5)
                connection.request("GET", "/missing")
                response = connection.getresponse()
                response.read()
                connection.close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("PHP built-in server did not become ready")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "server", None) is not None:
            cls.server.terminate()
            try:
                cls.server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.server.kill()
                cls.server.wait(timeout=5)
        if getattr(cls, "temp", None) is not None:
            cls.temp.cleanup()

    def _prepare_cookies(self, expired=False, idle_expired=False):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        path = "/prepare-idle-expired" if idle_expired else "/prepare-expired" if expired else "/prepare"
        connection.request("GET", path)
        response = connection.getresponse()
        self.assertEqual(response.status, 204)
        response.read()
        cookies = {}
        for value in response.headers.get_all("Set-Cookie", []):
            first = value.split(";", 1)[0]
            name, cookie_value = first.split("=", 1)
            cookies[name] = cookie_value
        connection.close()
        self.assertEqual(set(cookies), {"phpMyAdmin", "AtlasPmaSignon"})
        return "; ".join(f"{name}={value}" for name, value in cookies.items())

    def _prepare_logout_cookie(self):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", "/prepare-logout")
        response = connection.getresponse()
        self.assertEqual(response.status, 204)
        response.read()
        atlas = next(value.split(";", 1)[0] for value in response.headers.get_all("Set-Cookie", [])
                     if value.startswith("AtlasPmaSignon="))
        connection.close()
        return atlas

    def _request_json(self, path, cookie):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", path, headers={"Cookie": cookie})
        response = connection.getresponse()
        body = response.read()
        headers = response.headers
        status = response.status
        connection.close()
        return status, json.loads(body), headers

    def test_credentials_are_read_with_active_pma_session_restored(self):
        cookie = self._prepare_cookies()
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", "/phpmyadmin-auth", headers={"Cookie": cookie})
        response = connection.getresponse()
        body = response.read()
        connection.close()
        self.assertEqual(response.status, 200, body.decode("utf-8", errors="replace"))
        result = json.loads(body)
        self.assertTrue(result["credentials_match"], result)
        self.assertTrue(result["pma_session_restored"])
        self.assertFalse(result["credentials_empty"])
        self.assertNotIn(b"synthetic_signon_password_not_for_output", body)

    def test_expired_lease_fails_closed_and_restores_active_pma_session(self):
        cookie = self._prepare_cookies(expired=True)
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", "/phpmyadmin-auth", headers={"Cookie": cookie})
        response = connection.getresponse()
        body = response.read()
        connection.close()
        self.assertEqual(response.status, 200, body.decode("utf-8", errors="replace"))
        result = json.loads(body)
        self.assertTrue(result["pma_session_restored"])
        self.assertTrue(result["credentials_empty"])
        self.assertFalse(result["credentials_match"])
        self.assertNotIn(b"synthetic_signon_password_not_for_output", body)

    def test_idle_expired_lease_fails_closed_and_restores_active_pma_session(self):
        cookie = self._prepare_cookies(idle_expired=True)
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", "/phpmyadmin-auth", headers={"Cookie": cookie})
        response = connection.getresponse()
        body = response.read()
        connection.close()
        self.assertEqual(response.status, 200, body.decode("utf-8", errors="replace"))
        result = json.loads(body)
        self.assertTrue(result["pma_session_restored"])
        self.assertTrue(result["credentials_empty"])
        self.assertFalse(result["credentials_match"])
        self.assertNotIn(b"synthetic_signon_password_not_for_output", body)

    def test_post_login_lease_keeps_activity_and_credentials_survive_getter(self):
        initial_cookie = self._prepare_cookies()
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", "/post-login", headers={"Cookie": initial_cookie})
        response = connection.getresponse()
        body = response.read()
        set_cookies = response.headers.get_all("Set-Cookie", [])
        connection.close()
        self.assertEqual(response.status, 200, body.decode("utf-8", errors="replace"))
        self.assertTrue(json.loads(body)["last_activity_is_recent"])
        atlas_cookie = next(value.split(";", 1)[0] for value in set_cookies
                            if value.startswith("AtlasPmaSignon="))
        pma_cookie = next(value.split(";", 1)[0] for value in initial_cookie.split("; ")
                          if value.startswith("phpMyAdmin="))

        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", "/phpmyadmin-auth", headers={"Cookie": pma_cookie + "; " + atlas_cookie})
        response = connection.getresponse()
        body = response.read()
        connection.close()
        self.assertEqual(response.status, 200, body.decode("utf-8", errors="replace"))
        result = json.loads(body)
        self.assertTrue(result["credentials_match"])
        self.assertTrue(result["pma_session_restored"])
        self.assertNotIn(b"synthetic_signon_password_not_for_output", body)

    def test_logout_revokes_only_the_current_session_and_expires_its_cookie(self):
        first_cookie = self._prepare_logout_cookie()
        second_cookie = self._prepare_logout_cookie()

        status, body, headers = self._request_json("/logout-success", first_cookie)
        self.assertEqual(status, 200)
        self.assertEqual(body, {"revoked": True})
        expired = [value for value in headers.get_all("Set-Cookie", [])
                   if value.startswith("AtlasPmaSignon=") and "expires=" in value.lower()]
        self.assertTrue(expired, "logout must expire the current Atlas signon cookie")
        self.assertNotIn("synthetic_logout_password_not_for_output", str(body))

        status, other_state, _ = self._request_json("/inspect-logout", second_cookie)
        self.assertEqual(status, 200)
        self.assertEqual(other_state, {
            "has_password": True, "has_lease": True, "revocation_pending": False,
        })

    def test_failed_logout_clears_password_but_keeps_exact_lease_for_retry(self):
        cookie = self._prepare_logout_cookie()
        status, body, _ = self._request_json("/logout-pending", cookie)
        self.assertEqual(status, 503)
        self.assertEqual(body, {"revoked": False})
        status, state, _ = self._request_json("/inspect-logout", cookie)
        self.assertEqual(status, 200)
        self.assertEqual(state, {
            "has_password": False, "has_lease": True, "revocation_pending": True,
        })


if __name__ == "__main__":
    unittest.main()
