import unittest

from flare_sql_manager.errors import MariaDBError
from flare_sql_manager.mariadb import MariaDBAdapterProvider, MariaDBConfig
from flare_sql_manager.ssh_transport import SSHForwardConfig, _fingerprint


KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only\n-----END OPENSSH PRIVATE KEY-----"
FINGERPRINT = "SHA256:" + "A" * 43


def self_config(server_id):
    return MariaDBConfig(server_id=server_id, service_id="sql-manager.sql",
                         host="db.example", port=3306, username="manager",
                         password="not-a-real-secret", ca_file="/tmp/lab-ca.crt",
                         database_prefix="acct_")


class SSHForwardConfigTests(unittest.TestCase):
    def test_accepts_pinned_key_and_secret_material_is_not_in_repr(self):
        config = SSHForwardConfig("bastion.example", 2222, "sql-tunnel",
                                  FINGERPRINT, KEY, "fixture-passphrase")
        self.assertNotIn("fixture-only", repr(config))
        self.assertNotIn("fixture-passphrase", repr(config))

    def test_rejects_missing_fingerprint_and_arbitrary_destinations(self):
        with self.assertRaisesRegex(ValueError, "ssh_host_fingerprint_invalid"):
            SSHForwardConfig("bastion.example", 22, "user", "", KEY)
        with self.assertRaisesRegex(ValueError, "ssh_host_invalid"):
            SSHForwardConfig("bad/host", 22, "user", FINGERPRINT, KEY)

    def test_rejects_invalid_port_user_and_channel_limit(self):
        for kwargs, code in (
            ({"port": 70000}, "ssh_port_invalid"),
            ({"username": "user;command"}, "ssh_username_invalid"),
            ({"max_channels": 0}, "ssh_concurrency_invalid"),
        ):
            values = dict(host="bastion.example", port=22, username="sql-tunnel",
                          host_key_fingerprint=FINGERPRINT, private_key=KEY)
            values.update(kwargs)
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, code):
                SSHForwardConfig(**values)

    def test_fingerprint_uses_openssh_sha256_format(self):
        import paramiko
        key = paramiko.RSAKey.generate(2048)
        self.assertRegex(_fingerprint(key), r"^SHA256:[A-Za-z0-9+/]{43}$")


class MultiServerProviderTests(unittest.TestCase):
    def test_server_selection_is_account_scoped_and_checked(self):
        class Resolver:
            data = {
                ("account-a", "sql-a"): self_config("sql-a"),
                ("account-a", "sql-b"): self_config("sql-b"),
                ("account-b", "sql-c"): self_config("sql-c"),
            }

            def __call__(self, account_id):
                ids = self.server_ids_for_account(account_id)
                if len(ids) != 1:
                    raise RuntimeError("server selection required")
                return self.data[(account_id, ids[0])]

            def server_ids_for_account(self, account_id):
                return tuple(server for account, server in self.data if account == account_id)

            def for_server(self, account_id, server_id):
                return self.data[(account_id, server_id)]

        provider = MariaDBAdapterProvider(Resolver())
        self.assertEqual(provider.server_ids_for_account("account-a"), ("sql-a", "sql-b"))
        self.assertEqual(provider.for_server("account-a", "sql-b").config.server_id, "sql-b")
        with self.assertRaisesRegex(MariaDBError, "sql_server_not_authorized"):
            provider.for_server("account-a", "sql-c")
        with self.assertRaisesRegex(MariaDBError, "sql_server_selection_required"):
            provider.for_account("account-a")


if __name__ == "__main__":
    unittest.main()
