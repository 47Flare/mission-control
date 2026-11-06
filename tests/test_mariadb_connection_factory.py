import os
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

from mariadb_connection_factory import MariaDBConnectionSettings, PyMySQLConnectionFactory
from sql_read_adapter import AdapterUnavailable, SqlEndpoint


class ConnectionFactoryTests(unittest.TestCase):
    def setUp(self):
        self.ca = tempfile.NamedTemporaryFile(delete=False)
        self.ca.close()
        self.endpoint = SqlEndpoint('server-1', 'mariadb', 'db.example.test', 3306, True, 'cred-ref')
        self.connect = Mock(return_value=object())
        self.ssl_context = ssl.create_default_context()
        self.credentials = Mock(return_value={'username': 'lab-user', 'password': 'not-a-real-secret'})
        self.factory = PyMySQLConnectionFactory(
            self.endpoint, self.credentials, MariaDBConnectionSettings(self.ca.name),
            connect=self.connect, server_cursor_class=object,
        )

    def tearDown(self):
        os.unlink(self.ca.name)

    def test_tls_identity_timeouts_and_unbuffered_cursor_are_required(self):
        with patch('mariadb_connection_factory.ssl.create_default_context', return_value=self.ssl_context) as make_tls:
            result = self.factory('synthetic_db')
        make_tls.assert_called_once_with(cafile=self.ca.name)
        self.assertIs(result, self.connect.return_value)
        self.credentials.assert_called_once_with('cred-ref')
        kwargs = self.connect.call_args.kwargs
        self.assertEqual(kwargs['host'], 'db.example.test')
        self.assertEqual(kwargs['database'], 'synthetic_db')
        self.assertIsInstance(kwargs['ssl'], ssl.SSLContext)
        self.assertEqual(kwargs['ssl'].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(kwargs['ssl'].check_hostname)
        self.assertNotIn('ssl_verify_cert', kwargs)
        self.assertNotIn('ssl_verify_identity', kwargs)
        self.assertIs(kwargs['cursorclass'], object)
        self.assertEqual((kwargs['connect_timeout'], kwargs['read_timeout'], kwargs['write_timeout']), (3,8,8))
        self.assertFalse(kwargs['local_infile'])
        self.assertEqual(kwargs['client_flag'], 0)
        self.assertNotIn('not-a-real-secret', repr(self.factory))

    def test_tls_disabled_endpoint_is_rejected_before_credential_lookup(self):
        endpoint = SqlEndpoint('server-1', 'mariadb', 'db.example.test', 3306, False, 'cred-ref')
        factory = PyMySQLConnectionFactory(endpoint, self.credentials, MariaDBConnectionSettings(self.ca.name),
                                           connect=self.connect, server_cursor_class=object)
        with self.assertRaises(AdapterUnavailable): factory('synthetic_db')
        self.credentials.assert_not_called()
        self.connect.assert_not_called()

    def test_provider_and_connection_errors_are_sanitized(self):
        self.credentials.side_effect = RuntimeError('password leaked')
        with self.assertRaisesRegex(AdapterUnavailable, '^Secure database connection unavailable$'):
            self.factory('synthetic_db')
        self.assertNotIn('password leaked', str(self.factory.__class__))

    def test_invalid_settings_are_rejected(self):
        with self.assertRaises(ValueError): MariaDBConnectionSettings('')
        with self.assertRaises(ValueError): MariaDBConnectionSettings(self.ca.name, read_timeout=0)


if __name__ == '__main__': unittest.main()
