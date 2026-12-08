from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import struct
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sftp_manager.agent import (AgentError, AuthorizedKeyFiles, HostingProfile,
                               OpenSSHPolicyProbe, SftpAgentHTTPServer,
                               SftpLinuxAgent)
from sftp_manager.agent_client import SftpHTTPSAgent
from sftp_manager.authorized_keys import authorized_keys_main
from sftp_manager.agent_runtime import _build
from sftp_manager.keys import validate_ed25519_public_key

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    x509 = None


def public_key(byte=7):
    algorithm = b"ssh-ed25519"
    blob = (struct.pack(">I", len(algorithm)) + algorithm
            + struct.pack(">I", 32) + bytes([byte]) * 32)
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + " test-key"


class TestSftpLinuxAgent(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sftp-agent-",
                                                dir=Path(__file__).parent)
        self.root = Path(self.temp.name)
        self.state = self.root / "agent.sqlite3"
        self.keys = self.root / "authorized_keys"
        self.keys.mkdir()
        self.jail_a = self.root / "jail-a"
        self.jail_b = self.root / "jail-b"
        self.jail_a.mkdir()
        self.jail_b.mkdir()
        (self.jail_a / "site").mkdir()
        (self.jail_b / "site").mkdir()
        self.profiles = {
            "ref-a": HostingProfile("hosting-a", str(self.jail_a), "site-a",
                                     ("sftp_aaaaaaaa", "sftp_aaaaaaab")),
            "ref-b": HostingProfile("hosting-b", str(self.jail_b), "site-b",
                                     ("sftp_bbbbbbbb",)),
        }
        self.agent = SftpLinuxAgent("lab-100", self.state,
            AuthorizedKeyFiles(self.keys, validate_permissions=False), self.profiles,
            policy_probe=lambda _username, _jail: True,
            require_unprivileged=False, initialize=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_create_revoke_and_idempotent_retry(self):
        access_id, operation_id = uuid.uuid4().hex, str(uuid.uuid4())
        created = self.agent.create_access("lab-100", "ref-a", access_id,
                                           operation_id, public_key())
        self.assertEqual((created.status, created.username),
                         ("applied", "sftp_aaaaaaaa"))
        self.assertEqual(self.agent.create_access("lab-100", "ref-a", access_id,
            operation_id, public_key()), created)
        content = (self.keys / created.username).read_text()
        self.assertTrue(content.startswith("restrict ssh-ed25519 "))
        self.assertNotIn("private", content.lower())
        revoked = self.agent.revoke_access("lab-100", access_id, str(uuid.uuid4()))
        self.assertEqual(revoked.status, "applied")
        self.assertFalse((self.keys / created.username).exists())
        self.assertEqual(self.agent.list_accesses("lab-100", "ref-a"), ())

    def test_operation_receipt_query_is_bound_and_pending_is_not_applied(self):
        access_id, operation_id = uuid.uuid4().hex, str(uuid.uuid4())
        original_write = self.agent.key_files.write
        self.agent.key_files.write = lambda *_args: (_ for _ in ()).throw(
            OSError("synthetic key-file failure"))
        with self.assertRaises(OSError):
            self.agent.create_access("lab-100", "ref-a", access_id,
                                     operation_id, public_key())
        self.agent.key_files.write = original_write
        pending = self.agent.get_operation("lab-100", operation_id,
                                           "create", access_id)
        self.assertEqual(pending.status, "pending")
        self.assertIsNone(pending.username)
        with self.assertRaises(AgentError) as mismatch:
            self.agent.get_operation("lab-100", operation_id,
                                     "create", uuid.uuid4().hex)
        self.assertEqual(mismatch.exception.status, 409)
        with self.assertRaises(AgentError) as wrong_server:
            self.agent.get_operation("other-server", operation_id,
                                     "create", access_id)
        self.assertEqual(wrong_server.exception.status, 403)

    def test_key_rotation_is_atomic_and_payload_id_is_bound(self):
        access_id = uuid.uuid4().hex
        created = self.agent.create_access("lab-100", "ref-a", access_id,
            str(uuid.uuid4()), public_key())
        operation_id = str(uuid.uuid4())
        self.agent.replace_key("lab-100", access_id, operation_id, public_key(8))
        path = self.keys / created.username
        self.assertIn(validate_ed25519_public_key(public_key(8))[1],
                      self.agent.list_accesses("lab-100", "ref-a")[0]["fingerprint"])
        self.assertNotEqual(path.read_text(), "")
        with self.assertRaises(AgentError) as error:
            self.agent.replace_key("lab-100", access_id, operation_id, public_key(9))
        self.assertEqual(error.exception.code, "operation_id_payload_conflict")

    def test_different_hostings_use_different_preprovisioned_slots(self):
        first = self.agent.create_access("lab-100", "ref-a", uuid.uuid4().hex,
                                         str(uuid.uuid4()), public_key())
        second = self.agent.create_access("lab-100", "ref-b", uuid.uuid4().hex,
                                          str(uuid.uuid4()), public_key(8))
        self.assertNotEqual(first.username, second.username)
        self.assertEqual(len(self.agent.list_accesses("lab-100", "ref-a")), 1)
        self.assertEqual(len(self.agent.list_accesses("lab-100", "ref-b")), 1)
        with self.assertRaises(AgentError):
            self.agent.create_access("lab-100", "arbitrary-path", uuid.uuid4().hex,
                                     str(uuid.uuid4()), public_key())

    def test_operation_recovery_after_file_write_before_commit(self):
        access_id, operation_id = uuid.uuid4().hex, str(uuid.uuid4())
        finish = self.agent._complete
        failed = threading.Event()

        def fail_once(*args, **kwargs):
            if not failed.is_set():
                failed.set()
                raise OSError("synthetic crash window")
            return finish(*args, **kwargs)

        self.agent._complete = fail_once
        with self.assertRaises(OSError):
            self.agent.create_access("lab-100", "ref-a", access_id,
                                     operation_id, public_key())
        self.agent._complete = finish
        recovered = self.agent.create_access("lab-100", "ref-a", access_id,
                                             operation_id, public_key())
        self.assertEqual(recovered.status, "applied")
        self.assertTrue((self.keys / recovered.username).is_file())

    def test_concurrent_duplicate_create_converges_on_one_slot(self):
        access_id, operation_id = uuid.uuid4().hex, str(uuid.uuid4())
        barrier = threading.Barrier(8)

        def create():
            barrier.wait(timeout=3)
            return self.agent.create_access("lab-100", "ref-a", access_id,
                                            operation_id, public_key())

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _item: create(), range(8)))
        self.assertEqual({(item.username, item.status) for item in results},
                         {("sftp_aaaaaaaa", "applied")})
        self.assertEqual(len(self.agent.list_accesses("lab-100", "ref-a")), 1)

    def test_authorized_keys_helper_only_prints_the_named_restricted_key(self):
        access = self.agent.create_access("lab-100", "ref-a", uuid.uuid4().hex,
                                          str(uuid.uuid4()), public_key())
        output = []
        from unittest.mock import patch
        with patch("sys.stdout") as stdout:
            stdout.write.side_effect = output.append
            result = authorized_keys_main([str(self.keys), access.username])
        self.assertEqual(result, 0)
        self.assertTrue(output[0].startswith("restrict ssh-ed25519 "))
        self.assertEqual(authorized_keys_main([str(self.keys), "../../etc/passwd"]), 2)

    def test_demo6_adapter_uses_a_dedicated_sftp_slot_name(self):
        profile = HostingProfile("demo6", str(self.jail_a), "www-data",
                                 ("sftp_demo6e2e",))
        agent = SftpLinuxAgent("lab-100", self.root / "demo6.sqlite3",
            AuthorizedKeyFiles(self.keys, validate_permissions=False),
            {"demo6-dev": profile}, policy_probe=lambda _user, _jail: True,
            require_unprivileged=False, initialize=True)
        access = agent.create_access("lab-100", "demo6-dev", uuid.uuid4().hex,
            str(uuid.uuid4()), public_key())
        self.assertEqual(access.username, "sftp_demo6e2e")
        content = (self.keys / access.username).read_text(encoding="ascii")
        self.assertTrue(content.startswith("restrict ssh-ed25519 "))
        output = []
        from unittest.mock import patch
        with patch("sys.stdout") as stdout:
            stdout.write.side_effect = output.append
            result = authorized_keys_main([str(self.keys), "sftp_demo6e2e"])
        self.assertEqual(result, 0)
        self.assertEqual(output[0], content)
        self.assertEqual(authorized_keys_main([str(self.keys), "demo_demo5"]), 2)
        self.assertEqual(authorized_keys_main([str(self.keys), "demo_demo6"]), 2)

    def test_runtime_accepts_only_the_dedicated_demo6_slot_for_policy_snapshot(self):
        """The installed policy snapshot path supports the fixed demo6 SFTP identity."""
        from unittest.mock import patch
        from types import SimpleNamespace
        import sys
        config = {
            "server_id": "sharedhost-demo6-dev",
            "paths": {"state_db": str(self.root / "agent.sqlite3"),
                "authorized_keys_dir": str(self.keys),
                "sshd_config": "/etc/ssh/sshd_config_sftp_demo6",
                "authorized_keys_command": "/usr/local/bin/authorized-keys",
                "authorized_keys_user": "sftpkeys"},
            "tls": {"certificate": "/cert", "private_key": "/key",
                "client_ca": "/ca", "client_fingerprints": ["a" * 64]},
            "listener": {"host": "10.50.0.101", "port": 9443},
            "hostings": {"demo6-dev": {"hosting_id": "demo6",
                "jail_root": "/srv/47flare-sftp-demo6", "site_group": "www-data",
                "slots": ["sftp_demo6e2e"]}}}
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {"grp": SimpleNamespace(
                getgrnam=lambda _name: SimpleNamespace(gr_gid=0))}))
            stack.enter_context(patch("pathlib.Path.stat",
                return_value=SimpleNamespace(st_gid=0, st_mode=0o40750)))
            stack.enter_context(patch("sftp_manager.agent_runtime.os.name", "posix"))
            stack.enter_context(patch("sftp_manager.agent_runtime.os.getgroups",
                return_value=[0], create=True))
            stack.enter_context(patch("sftp_manager.agent_runtime.os.getegid",
                return_value=0, create=True))
            stack.enter_context(patch("sftp_manager.agent_runtime.AuthorizedKeyFiles"))
            probe_type = stack.enter_context(patch(
                "sftp_manager.agent_runtime.OpenSSHPolicyProbe"))
            agent = stack.enter_context(patch(
                "sftp_manager.agent_runtime.SftpLinuxAgent"))
            _build(config)
        self.assertEqual(probe_type.call_args.kwargs["verified_output_file"],
                         "/run/sshd/47flare-sftp-demo6-policy.txt")

    def test_locked_site_owner_is_not_an_authorized_sftp_slot(self):
        with self.assertRaisesRegex(ValueError, "hosting_slots_invalid"):
            SftpLinuxAgent("lab-100", self.root / "locked-owner.sqlite3",
                AuthorizedKeyFiles(self.keys, validate_permissions=False),
                {"demo6-dev": HostingProfile("demo6", str(self.jail_a),
                    "www-data", ("demo_demo6",))},
                policy_probe=lambda _user, _jail: True,
                require_unprivileged=False, initialize=True)

    def test_fixed_root_policy_probe_runs_only_its_allowlisted_command(self):
        config = self.root / "sshd_config"
        config.write_text("# dedicated test config\n", encoding="ascii")
        helper = self.root / "keys-command"
        helper.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        key_directory = self.root / "keys"
        key_directory.mkdir()
        authorized_command = f"authorizedkeyscommand {helper} {key_directory} %u"
        output = "\n".join((
            "forcecommand internal-sftp -d /site -u 0007 -P setstat,fsetstat,symlink,hardlink",
            f"chrootdirectory {self.jail_a}", "allowusers sftp_demo6e2e",
            "pubkeyauthentication yes",
            "authenticationmethods publickey", "pubkeyacceptedalgorithms ssh-ed25519",
            "authorizedkeysfile none", "authorizedkeyscommanduser sftpkeys",
            authorized_command,
            "strictmodes yes", "disableforwarding yes", "passwordauthentication no",
            "kbdinteractiveauthentication no", "challengeresponseauthentication no",
            "hostbasedauthentication no", "permituserenvironment no", "permituserrc no",
            "allowtcpforwarding no", "allowagentforwarding no",
            "allowstreamlocalforwarding no", "x11forwarding no", "permittunnel no",
            "permittty no", ""))
        command = ("/usr/bin/sudo", "-n", "--", "/usr/local/libexec/policy-check")
        probe = OpenSSHPolicyProbe(str(config),
            authorized_keys_command=str(helper),
            key_directory=str(key_directory), authorized_keys_user="sftpkeys",
            fixed_command=command)
        from types import SimpleNamespace
        from unittest.mock import patch
        with patch("sftp_manager.agent.subprocess.run",
                   return_value=SimpleNamespace(returncode=0, stdout=output)) as run:
            self.assertTrue(probe("sftp_demo6e2e", str(self.jail_a)))
        self.assertEqual(run.call_args.args[0], list(command))

    def test_demo6_policy_snapshot_is_root_owned_and_bound_to_config_digest(self):
        import hashlib
        import os
        config = self.root / "sshd_config"
        config.write_text("# dedicated test config\n", encoding="ascii")
        helper = self.root / "keys-command"
        helper.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        key_directory = self.root / "keys"
        key_directory.mkdir()
        output = "\n".join((
            "forcecommand internal-sftp -d /site -u 0007 -P setstat,fsetstat,symlink,hardlink",
            f"chrootdirectory {self.jail_a}", "allowusers sftp_demo6e2e",
            "pubkeyauthentication yes",
            "authenticationmethods publickey", "pubkeyacceptedalgorithms ssh-ed25519",
            "authorizedkeysfile none", "authorizedkeyscommanduser sftpkeys",
            f"authorizedkeyscommand {helper} {key_directory} %u",
            "strictmodes yes", "disableforwarding yes", "passwordauthentication no",
            "kbdinteractiveauthentication no", "challengeresponseauthentication no",
            "hostbasedauthentication no", "permituserenvironment no", "permituserrc no",
            "allowtcpforwarding no", "allowagentforwarding no",
            "allowstreamlocalforwarding no", "x11forwarding no", "permittunnel no",
            "permittty no", ""))
        marker = self.root / "verified-policy.txt"
        marker.write_text("# sshd-config-sha256=" + hashlib.sha256(
            config.read_bytes()).hexdigest() + "\n" + output, encoding="utf-8")
        os.chmod(marker, 0o644)
        probe = OpenSSHPolicyProbe(str(config),
            authorized_keys_command=str(helper), key_directory=str(key_directory),
            authorized_keys_user="sftpkeys", verified_output_file=str(marker))
        self.assertTrue(probe("sftp_demo6e2e", str(self.jail_a)))
        config.write_text("# changed without an sshd restart\n", encoding="ascii")
        self.assertFalse(probe("sftp_demo6e2e", str(self.jail_a)))

    def test_capabilities_fail_closed_without_a_validated_sshd_policy(self):
        agent = SftpLinuxAgent("lab-100", self.state,
            AuthorizedKeyFiles(self.keys, validate_permissions=False), self.profiles,
            require_unprivileged=False)
        values = agent.capabilities("lab-100")
        self.assertFalse(values["restricted_sftp"])
        self.assertFalse(values["password_auth"])
        self.assertFalse(values["port_forwarding"])
        self.assertEqual(values["operations"], [])


@unittest.skipIf(x509 is None, "cryptography is an optional test dependency")
class TestSftpAgentMutualTLS(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sftp-mtls-",
                                                dir=Path(__file__).parent)
        self.root = Path(self.temp.name)
        self.paths = {}
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        self.ca = (x509.CertificateBuilder().subject_name(x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "SFTP agent test CA")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                       "SFTP agent test CA")]))
            .public_key(self.ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .sign(self.ca_key, hashes.SHA256()))
        self._write_cert("ca.pem", self.ca)
        self.server_cert = self._leaf("server", server=True)
        self.client_cert = self._leaf("core-client", server=False)
        self.other_client_cert = self._leaf("other-client", server=False)
        keys_dir = self.root / "authorized_keys"
        keys_dir.mkdir()
        jail = self.root / "jail"
        jail.mkdir()
        (jail / "site").mkdir()
        self.local_agent = SftpLinuxAgent("lab-100", self.root / "state.sqlite3",
            AuthorizedKeyFiles(keys_dir, validate_permissions=False),
            {"ref": HostingProfile("hosting", str(jail), "site-group",
                                   ("sftp_aaaaaaaa",))},
            policy_probe=lambda _username, _jail: True,
            require_unprivileged=False, initialize=True)
        pin = hashlib.sha256(self.client_cert.public_bytes(
            serialization.Encoding.DER)).hexdigest()
        self.server = SftpAgentHTTPServer(("127.0.0.1", 0), self.local_agent,
            certificate=self.paths["server.crt"],
            private_key=self.paths["server.key"], client_ca=self.paths["ca.pem"],
            allowed_client_fingerprints=(pin,))
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self):
        if hasattr(self, "server"):
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
        self.temp.cleanup()

    def _leaf(self, common_name, *, server):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(self.ca.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True))
        if server:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost")]), critical=False).add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        else:
            builder = builder.add_extension(x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        cert = builder.sign(self.ca_key, hashes.SHA256())
        safe_name = common_name.replace("-", "_")
        self._write_cert(safe_name + ".crt", cert)
        self._write_key(safe_name + ".key", key)
        if server:
            self.paths["server.crt"], self.paths["server.key"] = (
                self.paths[safe_name + ".crt"], self.paths[safe_name + ".key"])
        elif common_name == "core-client":
            self.paths["client.crt"], self.paths["client.key"] = (
                self.paths[safe_name + ".crt"], self.paths[safe_name + ".key"])
        else:
            self.paths["other.crt"], self.paths["other.key"] = (
                self.paths[safe_name + ".crt"], self.paths[safe_name + ".key"])
        return cert

    def _write_cert(self, name, cert):
        path = self.root / name
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.paths[name] = str(path)

    def _write_key(self, name, key):
        path = self.root / name
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        self.paths[name] = str(path)

    def _client(self, cert, key):
        return SftpHTTPSAgent({"lab-100":
            f"https://localhost:{self.server.server_address[1]}"},
            ca_file=self.paths["ca.pem"], certificate=cert, private_key=key,
            timeout_seconds=3)

    def test_mutual_tls_pinning_and_limited_operations(self):
        client = self._client(self.paths["client.crt"], self.paths["client.key"])
        self.assertTrue(client.status("lab-100")["reachable"])
        access_id, operation_id = uuid.uuid4().hex, str(uuid.uuid4())
        created = client.create_access("lab-100", "ref", access_id,
                                       operation_id, public_key())
        self.assertEqual(created.status, "applied")
        recovered = client.get_operation("lab-100", operation_id, "create",
                                         access_id)
        self.assertEqual(recovered, created)
        with self.assertRaises(AgentError) as mismatch:
            client.get_operation("lab-100", operation_id, "create",
                                 uuid.uuid4().hex)
        self.assertEqual(mismatch.exception.status, 409)
        with self.assertRaises(AgentError) as missing:
            client.get_operation("lab-100", str(uuid.uuid4()), "create",
                                 access_id)
        self.assertEqual(missing.exception.status, 404)
        self.assertEqual(len(client.list_accesses("lab-100", "ref")), 1)
        denied = self._client(self.paths["other.crt"], self.paths["other.key"])
        with self.assertRaises(AgentError) as error:
            denied.get_operation("lab-100", operation_id, "create", access_id)
        self.assertEqual(error.exception.status, 403)

    def test_operation_receipt_query_is_mtls_read_only_and_bound(self):
        client = self._client(self.paths["client.crt"], self.paths["client.key"])
        access_id, operation_id = uuid.uuid4().hex, str(uuid.uuid4())
        with self.local_agent._transaction() as db:
            db.execute("INSERT INTO agent_operations(operation_id,action,access_id,"
                "payload_hash,status,response_json) VALUES(?,?,?,?,?,?)",
                (operation_id, "create", access_id, "a" * 64, "applied",
                 json.dumps({"operation_id": operation_id, "status": "applied",
                             "username": "sftp_aaaaaaaa"})))
        result = client.get_operation("lab-100", operation_id, "create", access_id)
        self.assertEqual((result.operation_id, result.status, result.username),
                         (operation_id, "applied", "sftp_aaaaaaaa"))
        with self.assertRaises(AgentError) as mismatch:
            client.get_operation("lab-100", operation_id, "create", uuid.uuid4().hex)
        self.assertEqual(mismatch.exception.status, 409)
        denied = self._client(self.paths["other.crt"], self.paths["other.key"])
        with self.assertRaises(AgentError) as unauthorized:
            denied.get_operation("lab-100", operation_id, "create", access_id)
        self.assertEqual(unauthorized.exception.status, 403)


if __name__ == "__main__":
    unittest.main()
