"""Destructive integration harness for CT 47003 only (unique codex_lab_* names)."""
from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
import logging
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import types
import unittest
import uuid

import paramiko
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

# The integration target exercises the route-independent adapter; only the
# package's Core contract import is stubbed because CT 47003 is not Atlas Core.
_core = types.ModuleType("core")
_core.__path__ = []
_contracts = types.ModuleType("core.contracts")
_contracts.AuthorizationRequest = object
sys.modules.setdefault("core", _core)
sys.modules.setdefault("core.contracts", _contracts)

from flare_sql_manager.errors import MariaDBError
from flare_sql_manager.mariadb import MariaDBAdapter, MariaDBAdapterProvider, MariaDBConfig
from flare_sql_manager.ssh_transport import SSHForwardConfig


ROOT = Path("/var/lib/sql-manager-lab/mission7")
ACK = "SQL_MANAGER_LAB_ACK"


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _daemon_is_already_running():
    exe = Path("/proc/255/exe")
    try:
        return exe.resolve().name == "mariadbd"
    except OSError:
        return False


class CT47003SshMariaDBLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get(ACK) != "ct47003-ssh-lab-only":
            raise unittest.SkipTest("explicit CT 47003 laboratory acknowledgement required")
        if os.geteuid() != 0 or not _daemon_is_already_running():
            raise RuntimeError("expected existing MariaDB PID 255; service is never started here")
        if not Path("/var/lib/mysql-lab-ssl/ca.crt").is_file():
            raise RuntimeError("laboratory CA missing")
        if (not shutil.which("sshd") or not shutil.which("useradd")
                or not shutil.which("userdel") or not shutil.which("openssl")):
            raise RuntimeError("OpenSSH server tooling unavailable")
        if not Path("/root/sql-manager-lab/admin-password").is_file():
            raise RuntimeError("laboratory SQL manager credential missing")

        cls.tag = uuid.uuid4().hex[:10]
        cls.db_a = f"codex_lab_m7a_{cls.tag}"
        cls.db_b = f"codex_lab_m7b_{cls.tag}"
        cls.user_a = f"codex_lab_user_m7_{cls.tag}"
        cls.sql_password = secrets.token_urlsafe(24)
        cls.work = ROOT / cls.tag
        ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
        ROOT.chmod(0o755)
        cls.work.mkdir(mode=0o755)
        cls._created_dbs = set()
        cls._created_users = set()
        cls._user_created = False
        cls.addClassCleanup(cls._cleanup_lab)
        cls.ssh_user = f"sm7{cls.tag[:8]}"
        private_password = secrets.token_urlsafe(32)
        password_hash = subprocess.run(
            [shutil.which("openssl"), "passwd", "-6", "-stdin"],
            input=private_password + "\n", capture_output=True, text=True, check=True).stdout.strip()
        del private_password
        ssh_home = cls.work / "ssh-home"
        ssh_home.mkdir(mode=0o700)
        subprocess.run(["useradd", "--system", "--no-create-home", "--shell",
                        "/bin/sh", "--home-dir", str(ssh_home), "--password",
                        password_hash, cls.ssh_user], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["chown", f"{cls.ssh_user}:{cls.ssh_user}", str(ssh_home)], check=True)
        subprocess.run(["passwd", "-u", cls.ssh_user], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls._user_created = True

        host_key = paramiko.RSAKey.generate(2048)
        client_key = paramiko.RSAKey.generate(2048)
        cls.ssh_fingerprint = "SHA256:" + __import__("base64").b64encode(
            __import__("hashlib").sha256(host_key.asbytes()).digest()).decode().rstrip("=")
        host_key_file = cls.work / "host_rsa"
        client_key_file = cls.work / "client_rsa"
        auth_file = ssh_home / "authorized_keys"
        host_key.write_private_key_file(str(host_key_file))
        client_key.write_private_key_file(str(client_key_file))
        host_key_file.chmod(0o600)
        client_key_file.chmod(0o600)
        auth_file.write_text(f"{client_key.get_name()} {client_key.get_base64()}\n")
        auth_file.chmod(0o600)
        subprocess.run(["chown", f"{cls.ssh_user}:{cls.ssh_user}", str(auth_file)], check=True)
        cls.client_private_key = client_key_file.read_text()
        cls.ssh_port = _free_port()
        cls.ssh_config_path = cls.work / "sshd_config"
        cls.ssh_log = open(cls.work / "sshd.log", "w", encoding="utf-8")
        cls.ssh_config_path.write_text("\n".join([
            f"Port {cls.ssh_port}", "ListenAddress 127.0.0.1",
            f"HostKey {host_key_file}", f"PidFile {cls.work / 'sshd.pid'}",
            f"AuthorizedKeysFile {auth_file}", "StrictModes yes", "UsePAM no",
            "AllowUsers " + cls.ssh_user, "PermitRootLogin no",
            "PubkeyAuthentication yes", "PasswordAuthentication no",
            "KbdInteractiveAuthentication no", "AuthenticationMethods publickey",
            "AllowTcpForwarding local", "PermitOpen localhost:3306",
            "GatewayPorts no", "PermitTTY no", "AllowAgentForwarding no",
            "X11Forwarding no", "PermitTunnel no", "MaxSessions 0",
            "LogLevel ERROR", "",
        ]))
        cls.ssh_config_path.chmod(0o600)
        sshd = shutil.which("sshd")
        subprocess.run([sshd, "-t", "-f", str(cls.ssh_config_path)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        cls.ssh_process = subprocess.Popen(
            [sshd, "-D", "-e", "-f", str(cls.ssh_config_path)],
            stdout=subprocess.DEVNULL, stderr=cls.ssh_log)
        cls._wait_for_ssh()

        cls.manager_password = Path("/root/sql-manager-lab/admin-password").read_text().strip()
        cls.ssh = SSHForwardConfig("127.0.0.1", cls.ssh_port, cls.ssh_user,
                                   cls.ssh_fingerprint, cls.client_private_key,
                                   connect_timeout=3, channel_timeout=3, max_channels=3)
        cls.config_a = cls._config(cls.db_a, cls.user_a, cls.manager_password,
                                   "lab-sql", "account-a", max_databases=1)
        cls.config_b = cls._config(cls.db_b, "codex_lab_user_b_", cls.manager_password,
                                   "lab-sql", "account-b", max_databases=1)
        cls.adapter_a = MariaDBAdapter(cls.config_a, account_id="account-a")
        cls.adapter_b = MariaDBAdapter(cls.config_b, account_id="account-b")

    @classmethod
    def _config(cls, prefix, user_prefix, password, server_id, account_id,
                max_databases=None):
        return MariaDBConfig(
            server_id=server_id, service_id="sql-manager.sql", host="localhost", port=3306,
            username="codex_mgr", password=password,
            ca_file="/var/lib/mysql-lab-ssl/ca.crt", database_prefix=prefix,
            sql_user_prefix=user_prefix, sql_user_host="localhost",
            max_databases=max_databases, max_sql_users=20,
            connect_timeout=3, read_timeout=5, write_timeout=5, max_concurrent=3,
            ssh=cls.ssh)

    @classmethod
    def _wait_for_ssh(cls):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if cls.ssh_process.poll() is not None:
                cls.ssh_log.flush()
                diagnostic = (cls.work / "sshd.log").read_text(errors="replace").strip().splitlines()
                detail = " | ".join(line[:220] for line in diagnostic[-80:]) or "no diagnostic"
                raise RuntimeError(f"isolated sshd failed to start: {detail}")
            try:
                with socket.create_connection(("127.0.0.1", cls.ssh_port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("isolated sshd did not become ready")

    @classmethod
    def _cleanup_lab(cls):
        cleanup_errors = []
        if getattr(cls, "_created_users", None):
            for username in cls._created_users:
                try:
                    cls.adapter_a.delete_sql_user(username)
                except Exception as exc:
                    cleanup_errors.append(f"sql_user_cleanup:{getattr(exc, 'code', 'failed')}")
        if getattr(cls, "_created_dbs", None):
            for adapter, database in cls._created_dbs:
                try:
                    adapter.delete_database(database, confirm_name=database)
                except Exception as exc:
                    cleanup_errors.append(f"database_cleanup:{getattr(exc, 'code', 'failed')}")
        process = getattr(cls, "ssh_process", None)
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        if getattr(cls, "ssh_log", None):
            cls.ssh_log.close()
        if getattr(cls, "_user_created", False):
            if shutil.which("pkill"):
                subprocess.run([shutil.which("pkill"), "-KILL", "-u", cls.ssh_user],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if shutil.which("pgrep"):
                for _ in range(30):
                    active = subprocess.run([shutil.which("pgrep"), "-u", cls.ssh_user],
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if active.returncode == 1:
                        break
                    time.sleep(0.1)
            removed = None
            for _ in range(5):
                removed = subprocess.run(["userdel", cls.ssh_user], check=False,
                                         capture_output=True, text=True)
                if removed.returncode == 0:
                    break
                time.sleep(0.2)
            if removed.returncode:
                cleanup_errors.append("ssh_lab_account_cleanup_failed")
        if getattr(cls, "work", None):
            if cls.work.parent == ROOT and re_full_tag(cls.work.name):
                shutil.rmtree(cls.work)
        if cleanup_errors:
            raise RuntimeError(";".join(cleanup_errors))

    def test_real_ssh_tls_crud_and_cross_account_isolation(self):
        health = self.adapter_a.test_connection()
        self.assertEqual(health["status"], "ok")
        self.assertTrue((health["tls_version"] or "").startswith("TLS"), health)
        self.adapter_a.create_database(self.db_a)
        self._created_dbs.add((self.adapter_a, self.db_a))
        self.adapter_b.create_database(self.db_b)
        self._created_dbs.add((self.adapter_b, self.db_b))
        self.assertEqual([r["name"] for r in self.adapter_a.list_databases()], [self.db_a])
        self.assertEqual([r["name"] for r in self.adapter_b.list_databases()], [self.db_b])
        with self.assertRaisesRegex(MariaDBError, "database_not_authorized"):
            self.adapter_a.delete_database(self.db_b, confirm_name=self.db_b)

        self.adapter_a.create_sql_user(self.user_a, self.sql_password)
        self._created_users.add(self.user_a)
        self.adapter_a.grant_database_access(self.user_a, self.db_a, ["SELECT"])
        self.assertEqual(self.adapter_a.get_sql_user_privileges(self.user_a, self.db_a)
                         ["privileges"], ["SELECT"])
        client_config = MariaDBConfig(
            server_id="lab-sql", service_id="sql-manager.sql", host="localhost", port=3306,
            username=self.user_a, password=self.sql_password,
            ca_file="/var/lib/mysql-lab-ssl/ca.crt", database_prefix="codex_lab_m7a_",
            ssh=self.ssh, connect_timeout=3, read_timeout=5, write_timeout=5)
        from flare_sql_manager.ssh_transport import SSHForwardingMariaDBTransport
        client_connection = SSHForwardingMariaDBTransport().open(client_config)
        try:
            with client_connection.cursor() as cursor:
                cursor.execute(f"USE `{self.db_a}`")
                cursor.execute("SELECT 1")
                self.assertEqual(cursor.fetchone(), (1,))
                with self.assertRaises(Exception):
                    cursor.execute(f"USE `{self.db_b}`")
        finally:
            client_connection.close()

        provider = MariaDBAdapterProvider(_ScopedResolver(self.config_a, self.config_b))
        self.assertEqual(provider.for_server("account-a", "lab-sql").config.server_id,
                         "lab-sql")
        with self.assertRaisesRegex(MariaDBError, "sql_server_not_authorized"):
            provider.for_server("account-a", "lab-sql-other")

    def test_real_host_key_auth_and_service_failures_are_sanitized(self):
        bad_fingerprint = "SHA256:" + ("A" * 42) + ("B" if self.ssh_fingerprint[-1] != "B" else "C")
        bad_host = SSHForwardConfig("127.0.0.1", self.ssh_port, self.ssh_user,
                                    bad_fingerprint, self.client_private_key, connect_timeout=3)
        base = self._config("codex_lab_", "codex_lab_user_", self.manager_password,
                            "bad-host", "account-a")
        with self.assertRaisesRegex(MariaDBError, "ssh_host_key_untrusted"):
            MariaDBAdapter(replace(base, ssh=bad_host)).test_connection()
        changed_fingerprint = self.ssh_fingerprint[:-1] + (
            "A" if self.ssh_fingerprint[-1] != "A" else "B")
        with self.assertRaisesRegex(MariaDBError, "ssh_host_key_untrusted"):
            MariaDBAdapter(replace(base, ssh=replace(
                self.ssh, host_key_fingerprint=changed_fingerprint))).test_connection()

        wrong_sql = self._config("codex_lab_", "codex_lab_user_", "invalid-sql-password",
                                 "bad-sql", "account-a")
        with self.assertRaisesRegex(MariaDBError, "sql_authentication_failed"):
            MariaDBAdapter(wrong_sql).test_connection()

        no_ssh = SSHForwardConfig("127.0.0.1", _free_port(), self.ssh_user,
                                  self.ssh_fingerprint, self.client_private_key,
                                  connect_timeout=1)
        unavailable = self._config("codex_lab_", "codex_lab_user_", self.manager_password,
                                   "no-ssh", "account-a")
        unavailable = replace(unavailable, ssh=no_ssh)
        with self.assertRaisesRegex(MariaDBError, "ssh_connection_failed"):
            MariaDBAdapter(unavailable).test_connection()

        other_key = paramiko.RSAKey.generate(2048)
        other_stream = __import__("io").StringIO()
        other_key.write_private_key(other_stream)
        bad_auth = replace(base, ssh=SSHForwardConfig(
            "127.0.0.1", self.ssh_port, self.ssh_user, self.ssh_fingerprint,
            other_stream.getvalue(), connect_timeout=3))
        with self.assertRaisesRegex(MariaDBError, "ssh_authentication_failed"):
            MariaDBAdapter(bad_auth).test_connection()

        encrypted = self.work / "encrypted_client_key"
        other_key.write_private_key_file(str(encrypted), password="lab-passphrase")
        wrong_passphrase = replace(base, ssh=SSHForwardConfig(
            "127.0.0.1", self.ssh_port, self.ssh_user, self.ssh_fingerprint,
            encrypted.read_text(), "incorrect-passphrase", connect_timeout=3))
        with self.assertRaisesRegex(MariaDBError, "ssh_private_key_invalid"):
            MariaDBAdapter(wrong_passphrase).test_connection()

        restricted_target = replace(base, port=3307)
        with self.assertRaisesRegex(MariaDBError, "ssh_sql_connection_failed"):
            MariaDBAdapter(restricted_target).test_connection()

    def test_real_quota_is_atomic_and_tunnel_recovers_after_close(self):
        names = [f"codex_lab_m7q_{self.tag}_{i}" for i in range(2)]
        quota_config = self._config(f"codex_lab_m7q_{self.tag}_", "codex_lab_user_",
                                    self.manager_password, "quota-sql", "account-quota",
                                    max_databases=1)
        quota_adapter = MariaDBAdapter(quota_config, account_id="account-quota")
        outcomes = []

        def create(name):
            try:
                quota_adapter.create_database(name)
                self._created_dbs.add((quota_adapter, name))
                outcomes.append("created")
            except MariaDBError as exc:
                outcomes.append(exc.code)

        threads = [threading.Thread(target=create, args=(name,)) for name in names]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=10)
        self.assertEqual(outcomes.count("created"), 1, outcomes)

        connection = quota_adapter.transport.open(quota_config)
        failure = []
        def long_query():
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT SLEEP(8)")
            except Exception as exc:
                failure.append(exc)
        worker = threading.Thread(target=long_query)
        worker.start()
        time.sleep(0.4)
        connection._forward.close()
        worker.join(timeout=5)
        connection.close()
        self.assertTrue(failure, "closing the SSH tunnel must interrupt an in-flight SQL query")
        recovered = quota_adapter.test_connection()
        self.assertEqual(recovered["status"], "ok")


class _ScopedResolver:
    def __init__(self, config_a, config_b):
        self.configs = {("account-a", config_a.server_id): config_a,
                        ("account-b", config_b.server_id): config_b}

    def server_ids_for_account(self, account):
        return tuple(server for (owner, server) in self.configs if owner == account)

    def __call__(self, account):
        ids = self.server_ids_for_account(account)
        if len(ids) != 1:
            raise MariaDBError("sql_server_selection_required")
        return self.configs[(account, ids[0])]

    def for_server(self, account, server):
        return self.configs[(account, server)]


def re_full_tag(value):
    return len(value) == 10 and all(char in "0123456789abcdef" for char in value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
