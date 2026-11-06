import os
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from database_provider import ProtectedSqlConfig
from sql_read_adapter import AdapterUnavailable


class CredentialTests(unittest.TestCase):
    def check(self, content, *, mode=0o600, owner=123):
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf8', delete=False) as f:
            f.write(content)
            name = f.name
        try:
            info = SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=owner, st_size=len(content.encode()))
            with patch.object(os, 'geteuid', return_value=123, create=True), \
                 patch.object(os, 'O_NOFOLLOW', 0, create=True), patch.object(os, 'fstat', return_value=info):
                return ProtectedSqlConfig.credentials(None, name)
        finally:
            os.unlink(name)

    def test_valid(self):
        result = self.check('[client]\nuser=synthetic\npassword=fixture%value\nhost=example.test\nport=3306\n')
        self.assertEqual(result['username'], 'synthetic')
        self.assertEqual(result['port'], 3306)
        self.assertEqual(result['password'], 'fixture%value')

    def test_invalid_inputs_fail_closed_without_secrets(self):
        for content, mode, owner in [
            ('[client]\nuser=synthetic\npassword=fixture-secret\nhost=x\n', 0o600, 123),
            ('[client]\nuser=x\npassword=fixture-secret\nhost=x\nport=0\n', 0o600, 123),
            ('[client]\nuser=x\npassword=fixture-secret\nhost=x\nport=3306\nextra=x\n', 0o600, 123),
            ('[client]\nuser=x\npassword=fixture-secret\nhost=x\nport=3306\n', 0o644, 123),
            ('[client]\nuser=x\npassword=fixture-secret\nhost=x\nport=3306\n', 0o600, 456),
        ]:
            with self.subTest(mode=mode, owner=owner):
                with self.assertRaises(AdapterUnavailable) as error:
                    self.check(content, mode=mode, owner=owner)
                self.assertNotIn('fixture-secret', str(error.exception))


if __name__ == '__main__': unittest.main()
