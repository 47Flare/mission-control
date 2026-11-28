from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from log_agent import (LogAgent, LogAgentError, _OpenLog,
                       _open_log, _regular, validate_log_agent_config)


FINGERPRINT = "a" * 64
BASE_TIME = "2026-11-28T10:00:00Z"


def source(*, account="account-a", resource="hosting-a", source_id="access-a",
           relative_path="site.log", isolation=None, rotations=0):
    return {"id": source_id, "account_id": account, "resource_id": resource,
            "server_resource_id": "server-a", "kind": "access", "server": "nginx",
            "root_id": "nginx-sites", "relative_path": relative_path,
            "rotation_count": rotations, "compressed_rotations": True,
            "isolation": isolation or {"mode": "dedicated"}, "status": "active"}


def config(root, sources=None):
    base = Path(root)
    ca, cert, key = (base / "ca.pem", base / "server.pem", base / "server.key")
    for file in (ca, cert, key):
        file.write_text("synthetic", encoding="ascii")
    return validate_log_agent_config({
        "format": 1,
        "listener": {"host": "127.0.0.1", "port": 9444,
                     "certificate": str(cert), "private_key": str(key),
                     "client_ca": str(ca)},
        "client_fingerprints": [FINGERPRINT],
        "log_roots": {"nginx-sites": str(base)},
        "sources": sources or [source()],
    })


def entry(message, *, host="a.example.test", status=200):
    return json.dumps({"ts": BASE_TIME, "level": "info", "status": status,
                       "host": host, "message": message}) + "\n"


class LogAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="log-agent-")
        self.root = Path(self.temp.name)
        self.files = {}
        self.cfg = config(self.root)

        def open_log(_root, relative, compressed=False):
            name = "/".join(relative)
            if name not in self.files:
                raise FileNotFoundError
            return io.BytesIO(self.files[name])

        self.open_patch = patch("log_agent._open_log", side_effect=open_log)
        self.open_patch.start()
        self.agent = LogAgent(lambda: self.cfg,
                              now=lambda: datetime(2026, 11, 28, 12, tzinfo=timezone.utc))

    def tearDown(self):
        self.agent.close()
        self.open_patch.stop()
        self.temp.cleanup()

    def request(self, **overrides):
        value = {"account_id": "account-a", "resource_id": "hosting-a",
                 "server_resource_id": "server-a", "source_id": "access-a",
                 "cursor": None, "max_lines": 100, "max_bytes": 8192,
                 "max_history_days": 30}
        value.update(overrides)
        return self.agent.handle(value, client_fingerprint=FINGERPRINT)

    def test_reads_synthetic_error_and_redacts_sensitive_fields(self):
        self.files["site.log"] = entry(
            "GET /login?password=private HTTP/1.1 Bearer abc.def user@example.test "
            "203.0.113.8 2001:db8::1 password:secret /var/www/acme/index.php", status=500).encode()
        page = self.request()
        self.assertEqual(len(page["entries"]), 1)
        item = page["entries"][0]
        self.assertEqual(item["status_code"], 500)
        self.assertNotIn("private", item["message"])
        self.assertNotIn("abc.def", item["message"])
        self.assertNotIn("user@example.test", item["message"])
        self.assertNotIn("203.0.113.8", item["message"])
        self.assertNotIn("2001:db8::1", item["message"])
        self.assertNotIn("secret", item["message"])
        self.assertNotIn("/var/www/acme", item["message"])

    def test_structured_log_without_message_does_not_echo_raw_record(self):
        self.files["site.log"] = (json.dumps({"ts": BASE_TIME, "email": "alice@example.test",
                                               "password": "hidden", "path": "/home/alice/private"}) + "\n").encode()
        item = self.request()["entries"][0]
        self.assertEqual(item["message"], "[structured log entry]")
        self.assertNotIn("alice", item["message"])
        self.assertNotIn("hidden", item["message"])

    def test_shared_json_log_is_filtered_by_host_configured_tenant_field(self):
        shared = source(isolation={"mode": "json_field", "field": "host",
                                  "value": "a.example.test"})
        self.cfg = config(self.root, [shared])
        self.files["site.log"] = (entry("belongs to A", host="a.example.test")
                                   + entry("belongs to B", host="b.example.test")).encode()
        page = self.request()
        self.assertEqual([row["message"] for row in page["entries"]], ["belongs to A"])

    def test_cross_account_binding_and_untrusted_client_are_denied(self):
        self.files["site.log"] = entry("synthetic").encode()
        with self.assertRaises(LogAgentError) as cross:
            self.request(account_id="account-b")
        self.assertEqual(cross.exception.status, 403)
        with self.assertRaises(LogAgentError):
            self.agent.handle({"account_id": "account-a", "resource_id": "hosting-a",
                "server_resource_id": "server-a", "source_id": "access-a", "cursor": None,
                "max_lines": 100, "max_bytes": 8192, "max_history_days": 30,
                "path": "/etc/passwd"}, client_fingerprint=FINGERPRINT)
        with self.assertRaises(LogAgentError):
            self.agent.handle(self._valid_request(), client_fingerprint="b" * 64)

    @staticmethod
    def _valid_request():
        return {"account_id": "account-a", "resource_id": "hosting-a",
                "server_resource_id": "server-a", "source_id": "access-a",
                "cursor": None, "max_lines": 100, "max_bytes": 8192,
                "max_history_days": 30}

    def test_rotation_order_and_one_use_opaque_cursor(self):
        rotated = source(rotations=1)
        self.cfg = config(self.root, [rotated])
        self.files["site.log.1.gz"] = entry("rotated older").encode()
        self.files["site.log"] = entry("active newer").encode()
        first = self.request(max_lines=1)
        self.assertEqual(first["entries"][0]["message"], "rotated older")
        self.assertTrue(first["has_more"])
        cursor = first["next_cursor"]
        self.assertTrue(cursor)
        second = self.request(cursor=cursor, max_lines=1)
        self.assertEqual(second["entries"][0]["message"], "active newer")
        self.assertFalse(second["has_more"])
        with self.assertRaises(LogAgentError) as replay:
            self.request(cursor=cursor)
        self.assertEqual(replay.exception.code, "cursor_invalid")

    def test_disabling_source_closes_existing_cursor_and_denies_next_page(self):
        self.files["site.log"] = (entry("one") + entry("two")).encode()
        first = self.request(max_lines=1)
        cursor = first["next_cursor"]
        self.assertTrue(cursor)
        self.cfg["sources"][("account-a", "hosting-a", "access-a")]["status"] = "disabled"
        with self.assertRaises(LogAgentError) as denied:
            self.request(cursor=cursor)
        self.assertEqual(denied.exception.status, 403)
        self.assertEqual(self.agent._cursors, {})

    def test_php_fpm_timestamp_without_timezone_defaults_to_utc(self):
        self.files["site.log"] = b"[28-Nov-2026 11:00:00] PHP Fatal error: synthetic\n"
        item = self.request()["entries"][0]
        self.assertEqual(item["timestamp"], "2026-11-28T11:00:00Z")

    def test_apache_and_nginx_error_timestamps_are_parsed(self):
        apache = b"[Sat Nov 28 11:00:00.000000 2026] [error] synthetic apache error\n"
        self.files["site.log"] = apache
        item = self.request()["entries"][0]
        self.assertEqual(item["timestamp"], "2026-11-28T11:00:00Z")
        self.files["site.log"] = b"2026/11/28 11:00:00 [error] 1#1: synthetic nginx error\n"
        item = self.request()["entries"][0]
        self.assertEqual(item["timestamp"], "2026-11-28T11:00:00Z")

    @unittest.skipIf(os.name == "nt", "the production openat/O_NOFOLLOW reader requires POSIX")
    def test_reads_real_synthetic_file_through_no_follow_opener(self):
        self.open_patch.stop()
        path = self.root / "site.log"
        path.write_text(entry("real synthetic line", status=500), encoding="utf-8")
        stream = _open_log(str(self.root), ("site.log",), compressed=False)
        self.agent.close()
        with patch("log_agent._open_log", return_value=stream):
            page = self.request()
        self.assertEqual(page["entries"][0]["message"], "real synthetic line")

    def test_recent_history_and_limits_are_enforced(self):
        old = json.dumps({"ts": "2020-01-01T00:00:00Z", "message": "old"}) + "\n"
        self.files["site.log"] = (old + entry("recent")).encode()
        self.assertEqual([row["message"] for row in self.request(max_history_days=2)["entries"]],
                         ["recent"])
        with self.assertRaises(LogAgentError):
            self.request(max_lines=True)
        with self.assertRaises(LogAgentError):
            self.request(max_bytes=1)

    def test_configuration_rejects_path_traversal_and_missing_tenant_filter(self):
        raw_source = source(relative_path="../shared/access.log")
        raw = {"format": 1,
               "listener": {"host": "127.0.0.1", "port": 9444,
                            "certificate": str(self.root / "server.pem"),
                            "private_key": str(self.root / "server.key"),
                            "client_ca": str(self.root / "ca.pem")},
               "client_fingerprints": [FINGERPRINT], "log_roots": {"nginx-sites": str(self.root)},
               "sources": [raw_source]}
        with self.assertRaises(LogAgentError):
            validate_log_agent_config(raw)
        raw_source = source(isolation={"mode": "json_field", "field": "host"})
        raw["sources"] = [raw_source]
        with self.assertRaises(LogAgentError):
            validate_log_agent_config(raw)

    def test_root_owned_group_readonly_private_config_is_accepted(self):
        fake_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o440,
                                    st_uid=0, st_gid=1234)
        target = Path("/etc/47flare/log-agent/agent.json")
        with patch("log_agent.os.name", "posix"), \
             patch("log_agent.Path.lstat", return_value=fake_stat), \
             patch("log_agent.Path.resolve", return_value=target), \
             patch("log_agent.os.geteuid", return_value=1000, create=True), \
             patch("log_agent.os.getegid", return_value=1234, create=True), \
             patch("log_agent.os.getgroups", return_value=[1234], create=True):
            self.assertEqual(_regular(str(target), private=True), str(target))

        fake_stat.st_mode = stat.S_IFREG | 0o460
        with patch("log_agent.os.name", "posix"), \
             patch("log_agent.Path.lstat", return_value=fake_stat), \
             patch("log_agent.Path.resolve", return_value=target), \
             patch("log_agent.os.geteuid", return_value=1000, create=True), \
             patch("log_agent.os.getegid", return_value=1234, create=True), \
             patch("log_agent.os.getgroups", return_value=[1234], create=True):
            with self.assertRaises(LogAgentError) as raised:
                _regular(str(target), private=True)
            self.assertEqual(raised.exception.code, "agent_configuration_permissions_invalid")
if __name__ == "__main__":
    unittest.main()
