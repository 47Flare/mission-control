"""Opt-in OpenSSH checks for the authorized demo6 DEV endpoint only.

The access itself must first be created in the Atlas SFTP Manager UI. These
tests use that access's private Ed25519 key and never call a fake agent.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import uuid


_ENABLED = os.environ.get("SFTP_DEMO6_REAL_ENABLE") == "1"
_EXPECT_REVOKED = os.environ.get("SFTP_DEMO6_REAL_EXPECT_REVOKED") == "1"


@unittest.skipUnless(_ENABLED, "requires an Atlas-created demo6 DEV key and real OpenSSH")
class TestSftpDemo6OpenSSH(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.host = os.environ.get("SFTP_DEMO6_REAL_HOST", "192.168.1.101")
        cls.port = int(os.environ.get("SFTP_DEMO6_REAL_PORT", "2222"))
        cls.username = os.environ.get("SFTP_DEMO6_REAL_USER", "sftp_demo6e2e")
        cls.key = Path(os.environ.get("SFTP_DEMO6_REAL_KEY", ""))
        cls.known_hosts = Path(os.environ.get("SFTP_DEMO6_REAL_KNOWN_HOSTS", ""))
        if (cls.host != "192.168.1.101" or cls.port != 2222
                or cls.username != "sftp_demo6e2e"
                or not cls.key.is_file() or not cls.known_hosts.is_file()
                or not shutil.which("ssh") or not shutil.which("sftp")):
            raise RuntimeError("demo6 integration is pinned to 192.168.1.101:2222/sftp_demo6e2e")
        cls.work = tempfile.TemporaryDirectory(prefix="sftp-demo6-real-")
        cls.local = Path(cls.work.name)
        cls.global_known_hosts = "NUL" if os.name == "nt" else "/dev/null"

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "work"):
            cls.work.cleanup()

    def _common(self):
        return ["-P", str(self.port), "-i", str(self.key),
            "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oPreferredAuthentications=publickey", "-oPasswordAuthentication=no",
            "-oKbdInteractiveAuthentication=no", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + str(self.known_hosts),
            "-oGlobalKnownHostsFile=" + self.global_known_hosts]

    def _sftp(self, commands, *, expect_success=True):
        result = subprocess.run(["sftp", *self._common(), "-b", "-",
            f"{self.username}@{self.host}"], input="\n".join(commands) + "\n",
            text=True, capture_output=True, timeout=15, check=False)
        if expect_success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_upload_download_edit_delete_and_chroot_isolation(self):
        name = "sftp-demo6-e2e-" + uuid.uuid4().hex + ".txt"
        source = self.local / "source.txt"
        downloaded = self.local / "downloaded.txt"
        source.write_text("demo6 SFTP proof v1", encoding="utf-8")
        self._sftp([f"put {source} /site/{name}", f"get /site/{name} {downloaded}"])
        self.assertEqual(downloaded.read_text(encoding="utf-8"), "demo6 SFTP proof v1")

        source.write_text("demo6 SFTP proof v2", encoding="utf-8")
        self._sftp([f"put {source} /site/{name}", f"get /site/{name} {downloaded}"])
        self.assertEqual(downloaded.read_text(encoding="utf-8"), "demo6 SFTP proof v2")

        listing = self._sftp([f"ls -l /site/{name}"])
        permissions = re.search(r"(?m)^(-[rwxstST*-]{9})\s+\S+\s+\S+\s+\S+\s+\d+\b",
                                listing.stdout)
        self.assertIsNotNone(permissions, listing.stdout)
        # Some Windows OpenSSH builds render permission bits they cannot map
        # from the server attributes as '*'. The owner read/write bits remain
        # visible here; the demo6 runbook records the authoritative Linux stat.
        self.assertTrue(permissions.group(1).startswith("-rw-"), listing.stdout)

        self._sftp(["ls /"], expect_success=True)
        self._sftp(["ls /var/www/demo5"], expect_success=False)
        self._sftp(["get /etc/passwd " + str(self.local / "passwd")],
                   expect_success=False)
        self._sftp([f"ls /site/../../var/www/demo5"], expect_success=False)
        self._sftp([f"rm /site/{name}"])

    def test_password_shell_and_tcp_forwarding_are_blocked(self):
        password = subprocess.run(["ssh", "-p", str(self.port),
            "-oBatchMode=yes", "-oPubkeyAuthentication=no",
            "-oPreferredAuthentications=password,keyboard-interactive",
            "-oNumberOfPasswordPrompts=0", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + str(self.known_hosts),
            "-oGlobalKnownHostsFile=" + self.global_known_hosts,
            f"{self.username}@{self.host}"], text=True, capture_output=True,
            timeout=6, check=False)
        self.assertNotEqual(password.returncode, 0)

        shell = subprocess.run(["ssh", "-p", str(self.port), "-i", str(self.key),
            "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + str(self.known_hosts),
            "-oGlobalKnownHostsFile=" + self.global_known_hosts,
            f"{self.username}@{self.host}", "id"], text=True, capture_output=True,
            timeout=6, check=False)
        self.assertNotIn("uid=", shell.stdout + shell.stderr)

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            local_port = sock.getsockname()[1]
        forward = subprocess.Popen(["ssh", "-N", "-p", str(self.port),
            "-i", str(self.key), "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + str(self.known_hosts),
            "-oGlobalKnownHostsFile=" + self.global_known_hosts,
            "-L", f"127.0.0.1:{local_port}:127.0.0.1:2222",
            f"{self.username}@{self.host}"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            connected = False
            try:
                with socket.create_connection(("127.0.0.1", local_port), timeout=1) as sock:
                    sock.settimeout(1)
                    connected = sock.recv(32).startswith(b"SSH-2.0-")
            except OSError:
                pass
            self.assertFalse(connected, "port forwarding reached the isolated SSH endpoint")
        finally:
            forward.terminate()
            try:
                forward.wait(timeout=2)
            except subprocess.TimeoutExpired:
                forward.kill()
                forward.wait(timeout=2)

    @unittest.skipUnless(_EXPECT_REVOKED, "rerun after revoking the key in Atlas")
    def test_revoked_public_key_is_refused(self):
        denied = self._sftp(["ls /site"], expect_success=False)
        self.assertNotEqual(denied.returncode, 0)


if __name__ == "__main__":
    unittest.main()
