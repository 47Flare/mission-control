"""Opt-in OpenSSH end-to-end tests for a disposable loopback Linux lab only."""
from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
import stat

from sftp_manager.agent_client import SftpHTTPSAgent


_ENABLED = (sys.platform.startswith("linux")
            and os.environ.get("SFTP_AGENT_E2E_ENABLE") == "1")


@unittest.skipUnless(_ENABLED,
    "requires an explicitly enabled, disposable Linux SFTP agent/sshd lab")
class TestSftpAgentOpenSSH(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sftp_host = os.environ.get("SFTP_AGENT_E2E_SFTP_HOST", "")
        cls.sftp_port = int(os.environ.get("SFTP_AGENT_E2E_SFTP_PORT", "0"))
        cls.agent_url = os.environ.get("SFTP_AGENT_E2E_AGENT_URL", "")
        cls.server_id = os.environ.get("SFTP_AGENT_E2E_SERVER_ID", "")
        cls.hosting_ref_a = os.environ.get("SFTP_AGENT_E2E_HOSTING_REF_A", "")
        cls.hosting_ref_b = os.environ.get("SFTP_AGENT_E2E_HOSTING_REF_B", "")
        cls.known_hosts = os.environ.get("SFTP_AGENT_E2E_KNOWN_HOSTS", "")
        cls.ca = os.environ.get("SFTP_AGENT_E2E_CA", "")
        cls.client_cert = os.environ.get("SFTP_AGENT_E2E_CLIENT_CERT", "")
        cls.client_key = os.environ.get("SFTP_AGENT_E2E_CLIENT_KEY", "")
        cls.site_fixture = os.environ.get("SFTP_AGENT_E2E_SITE_FIXTURE", "")
        required_files = (cls.known_hosts, cls.ca, cls.client_cert, cls.client_key)
        if (cls.sftp_host not in ("127.0.0.1", "::1", "localhost")
                or not 1 <= cls.sftp_port <= 65535
                or not cls.agent_url.startswith("https://localhost:")
                and not cls.agent_url.startswith("https://127.0.0.1:")
                or not cls.server_id.startswith("lab-")
                or not cls.hosting_ref_a.startswith("lab-")
                or not cls.hosting_ref_b.startswith("lab-")
                or cls.hosting_ref_a == cls.hosting_ref_b
                or any(not Path(item).is_file() for item in required_files)):
            raise RuntimeError("SFTP E2E requires pinned loopback lab config and client TLS files")
        if cls.site_fixture and not Path(cls.site_fixture).is_file():
            raise RuntimeError("site permission fixture must be a pre-created lab file")
        cls.site_fixture_before = (cls._stat_fixture(cls.site_fixture)
                                   if cls.site_fixture else None)
        cls.agent = SftpHTTPSAgent({cls.server_id: cls.agent_url},
            ca_file=cls.ca, certificate=cls.client_cert,
            private_key=cls.client_key, timeout_seconds=5)
        cls.work = tempfile.TemporaryDirectory(prefix="sftp-e2e-", dir="/tmp")
        cls.local = Path(cls.work.name)
        cls.key_a = cls.local / "client-a"
        cls.key_b = cls.local / "client-b"
        for key_path in (cls.key_a, cls.key_b):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-f", str(key_path)], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10)
        cls.access_a, cls.access_b = uuid.uuid4().hex, uuid.uuid4().hex
        cls.operation_a, cls.operation_b = str(uuid.uuid4()), str(uuid.uuid4())
        public_a = Path(str(cls.key_a) + ".pub").read_text()
        public_b = Path(str(cls.key_b) + ".pub").read_text()
        with ThreadPoolExecutor(max_workers=2) as pool:
            create_a = pool.submit(cls.agent.create_access, cls.server_id,
                cls.hosting_ref_a, cls.access_a, cls.operation_a, public_a)
            create_b = pool.submit(cls.agent.create_access, cls.server_id,
                cls.hosting_ref_b, cls.access_b, cls.operation_b, public_b)
            created_a, created_b = create_a.result(timeout=10), create_b.result(timeout=10)
        created_b = cls.agent.create_access(cls.server_id, cls.hosting_ref_b,
            cls.access_b, cls.operation_b, Path(str(cls.key_b) + ".pub").read_text())
        if not created_a.username or not created_b.username:
            raise RuntimeError("lab agent did not return pre-provisioned SFTP usernames")
        cls.user_a, cls.user_b = created_a.username, created_b.username

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "agent"):
            for access_id, operation_id in ((getattr(cls, "access_a", None), str(uuid.uuid4())),
                                            (getattr(cls, "access_b", None), str(uuid.uuid4()))):
                if access_id:
                    try:
                        cls.agent.revoke_access(cls.server_id, access_id, operation_id)
                    except Exception:
                        pass
        if getattr(cls, "site_fixture", "") and getattr(cls, "site_fixture_before", None):
            if cls._stat_fixture(cls.site_fixture) != cls.site_fixture_before:
                raise AssertionError("site fixture ownership/mode changed during SFTP operations")
        if hasattr(cls, "work"):
            cls.work.cleanup()

    @staticmethod
    def _stat_fixture(path):
        value = Path(path).stat(follow_symlinks=False)
        return value.st_uid, value.st_gid, stat.S_IMODE(value.st_mode)

    def _sftp(self, username, key_path, commands, *, expect_success=True):
        result = subprocess.run(["sftp", "-P", str(self.sftp_port), "-b", "-",
            "-i", str(key_path), "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oPreferredAuthentications=publickey", "-oPasswordAuthentication=no",
            "-oKbdInteractiveAuthentication=no", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + self.known_hosts,
            "-oGlobalKnownHostsFile=/dev/null", f"{username}@{self.sftp_host}"],
            input="\n".join(commands) + "\n", text=True, capture_output=True,
            timeout=12, check=False)
        if expect_success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_file_operations_and_hosting_isolation(self):
        name = "sftp-e2e-" + uuid.uuid4().hex[:12] + ".txt"
        source = self.local / "source.txt"
        downloaded = self.local / "downloaded.txt"
        source.write_text("synthetic upload v1", encoding="utf-8")
        self._sftp(self.user_a, self.key_a, [f"put {source} /site/{name}"])
        self._sftp(self.user_a, self.key_a, [f"get /site/{name} {downloaded}"])
        self.assertEqual(downloaded.read_text(encoding="utf-8"), "synthetic upload v1")
        source.write_text("synthetic edit v2", encoding="utf-8")
        self._sftp(self.user_a, self.key_a, [f"put {source} /site/{name}"])
        self._sftp(self.user_a, self.key_a, [f"get /site/{name} {downloaded}"])
        self.assertEqual(downloaded.read_text(encoding="utf-8"), "synthetic edit v2")
        denied = self._sftp(self.user_b, self.key_b,
            [f"get /site/{name} {self.local / 'foreign.txt'}"], expect_success=False)
        self.assertNotEqual(denied.returncode, 0)
        self._sftp(self.user_a, self.key_a, [f"rm /site/{name}"])

    def test_password_shell_and_port_forwarding_are_denied(self):
        result = subprocess.run(["ssh", "-p", str(self.sftp_port),
            "-oBatchMode=yes", "-oPubkeyAuthentication=no",
            "-oPreferredAuthentications=password,keyboard-interactive",
            "-oNumberOfPasswordPrompts=0", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + self.known_hosts,
            "-oGlobalKnownHostsFile=/dev/null", f"{self.user_a}@{self.sftp_host}"],
            input="not-a-real-password\n", text=True, capture_output=True,
            timeout=5, check=False)
        self.assertNotEqual(result.returncode, 0)
        shell = subprocess.run(["ssh", "-p", str(self.sftp_port),
            "-i", str(self.key_a), "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + self.known_hosts,
            "-oGlobalKnownHostsFile=/dev/null", f"{self.user_a}@{self.sftp_host}", "id"],
            text=True, capture_output=True, timeout=5, check=False)
        self.assertNotIn("uid=", shell.stdout + shell.stderr)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            forward_port = sock.getsockname()[1]
        with socket.socket() as target:
            target.bind(("127.0.0.1", 0))
            target_port = target.getsockname()[1]
        forward = subprocess.Popen(["ssh", "-N", "-p", str(self.sftp_port),
            "-i", str(self.key_a), "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oExitOnForwardFailure=yes", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + self.known_hosts,
            "-oGlobalKnownHostsFile=/dev/null", "-L",
            f"127.0.0.1:{forward_port}:127.0.0.1:{target_port}",
            f"{self.user_a}@{self.sftp_host}"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(0.4)
            try:
                with socket.create_connection(("127.0.0.1", forward_port), timeout=0.5):
                    pass
            except OSError:
                pass
            else:
                self.fail("local port-forward listener unexpectedly became available")
        finally:
            forward.terminate()
            try:
                forward.wait(timeout=2)
            except subprocess.TimeoutExpired:
                forward.kill()
                forward.wait(timeout=2)

    def test_revocation_removes_key_and_denies_future_sftp(self):
        result = self.agent.revoke_access(self.server_id, self.access_a,
                                          str(uuid.uuid4()))
        self.assertEqual(result.status, "applied")
        denied = self._sftp(self.user_a, self.key_a, ["ls /site"],
                            expect_success=False)
        self.assertNotEqual(denied.returncode, 0)


if __name__ == "__main__":
    unittest.main()
