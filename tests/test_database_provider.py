import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from database_provider import (
    MariaDBAdapterFactory, MariaDBCredentials, ProviderConfigurationError,
    ProviderLimits, ProviderUnavailable, ProtectedCredentialsProvider,
    SqlDatabaseProvider, build_core_database_read_service,
)


class _Context:
    server_id = "server-1"
    sql_database = "synthetic_schema"


class _Connection:
    def __init__(self):
        self.closed = False

    def cursor(self):
        raise AssertionError("connection test must not run SQL")

    def close(self):
        self.closed = True


class DatabaseProviderTests(unittest.TestCase):
    def test_default_provider_is_disabled_and_ignores_environment_variables(self):
        called = []
        with patch.dict(os.environ, {"SQL_READ_PROVIDER": "mariadb",
                                     "SQL_MARIADB_READ_ENABLED": "1"}):
            provider = SqlDatabaseProvider()
            with self.assertRaises(ProviderUnavailable):
                provider.open(_Context())
        self.assertEqual(called, [])

    def test_real_provider_requires_two_explicit_backend_switches(self):
        factory_calls = []
        factory = lambda _ctx: factory_calls.append(True)
        disabled = SqlDatabaseProvider(mode="mariadb", mariadb_factory=factory)
        with self.assertRaises(ProviderUnavailable):
            disabled.open(_Context())
        self.assertEqual(factory_calls, [])
        enabled = SqlDatabaseProvider(mode="mariadb", mariadb_enabled=True,
                                      mariadb_factory=lambda _ctx: "adapter")
        self.assertEqual(enabled.open(_Context()), "adapter")

    def test_synthetic_provider_is_explicit_and_has_no_network_fallback(self):
        provider = SqlDatabaseProvider(mode="synthetic", synthetic_factory=lambda _ctx: "fake")
        self.assertEqual(provider.open(_Context()), "fake")
        with self.assertRaises(ProviderUnavailable):
            SqlDatabaseProvider(mode="synthetic").open(_Context())

    def test_provider_limits_are_bounded(self):
        self.assertEqual(ProviderLimits().max_rows, 200)
        self.assertEqual(ProviderLimits().max_page_columns, 20)
        with self.assertRaises(ValueError):
            ProviderLimits(connect_timeout=0)
        with self.assertRaises(ValueError):
            ProviderLimits(max_rows=201)
        with self.assertRaises(ValueError):
            ProviderLimits(max_result_bytes=1024 * 1024 + 1)

    def test_ini_credentials_are_read_from_protected_backend_files(self):
        with tempfile.TemporaryDirectory() as directory:
            credential_file = Path(directory) / "credentials.cnf"
            ca_file = Path(directory) / "ca.crt"
            credential_file.write_text(
                "[client]\nhost=db.internal\nport=3306\nuser=reader\npassword=synthetic-secret\n",
                encoding="utf-8",
            )
            ca_file.write_text("synthetic CA fixture", encoding="utf-8")
            permissions = lambda path, *, secret: path.exists()
            source = ProtectedCredentialsProvider(
                {"server-1": credential_file}, {"server-1": ca_file},
                permission_check=permissions,
            )
            credentials = source("server-1")
            self.assertEqual((credentials.host, credentials.port, credentials.user),
                             ("db.internal", 3306, "reader"))
            self.assertNotIn("synthetic-secret", repr(credentials))
            self.assertNotIn("password", repr(credentials))

    def test_ini_credentials_fail_closed_for_missing_files_or_unsafe_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials.cnf"
            ca = Path(directory) / "ca.crt"
            path.write_text("[client]\nuser=reader\n", encoding="utf-8")
            ca.write_text("ca", encoding="utf-8")
            denied = ProtectedCredentialsProvider(
                {"server-1": path}, {"server-1": ca}, permission_check=lambda *_a, **_k: False)
            with self.assertRaises(ProviderConfigurationError):
                denied("server-1")
            allowed = ProtectedCredentialsProvider(
                {"server-1": path}, {"server-1": ca}, permission_check=lambda *_a, **_k: True)
            with self.assertRaises(ProviderConfigurationError):
                allowed("server-1")
            with self.assertRaises(ProviderConfigurationError):
                allowed("unknown-server")

    def test_credential_file_rejects_extra_database_or_tls_overrides(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials.cnf"
            ca = Path(directory) / "ca.crt"
            path.write_text(
                "[client]\nhost=db.internal\nport=3306\nuser=reader\npassword=x\n"
                "database=attacker_schema\n", encoding="utf-8")
            ca.write_text("ca", encoding="utf-8")
            source = ProtectedCredentialsProvider(
                {"server-1": path}, {"server-1": ca}, permission_check=lambda *_a, **_k: True)
            with self.assertRaises(ProviderConfigurationError):
                source("server-1")

    def test_factory_uses_catalog_schema_backend_credentials_and_required_tls(self):
        connection = _Connection()
        args = {}

        def connect(**kwargs):
            args.update(kwargs)
            return connection

        credentials = MariaDBCredentials("db.internal", 3306, "reader", "secret", "/protected/ca.crt")
        factory = MariaDBAdapterFactory(lambda server_id: credentials, connector=connect)
        adapter = factory(_Context())
        self.assertEqual(args["database"], "synthetic_schema")
        self.assertEqual(args["host"], "db.internal")
        self.assertEqual(args["user"], "reader")
        self.assertNotIn("schema", args)
        self.assertEqual(args["ssl_ca"], "/protected/ca.crt")
        self.assertIs(args["ssl_verify_cert"], True)
        self.assertIs(args["ssl_verify_identity"], True)
        self.assertIs(args["ssl_disabled"], False)
        self.assertIs(args["local_infile"], False)
        self.assertEqual((args["connect_timeout"], args["read_timeout"], args["write_timeout"]),
                         (3, 5, 5))
        adapter.close()
        self.assertTrue(connection.closed)

    def test_factory_rejects_missing_credentials_before_connector(self):
        called = []
        factory = MariaDBAdapterFactory(lambda _server: None,
                                        connector=lambda **_kwargs: called.append(True))
        with self.assertRaises(ProviderConfigurationError):
            factory(_Context())
        self.assertEqual(called, [])

    def test_factory_rejects_untrusted_schema_before_connector(self):
        called = []
        factory = MariaDBAdapterFactory(
            lambda _server: MariaDBCredentials("db.internal", 3306, "reader", "x", "/ca"),
            connector=lambda **_kwargs: called.append(True),
        )
        context = _Context()
        context.sql_database = "schema; DROP DATABASE x"
        with self.assertRaises(ProviderConfigurationError):
            factory(context)
        self.assertEqual(called, [])

    def test_core_service_assembly_requires_audit_and_reuses_database_read_service(self):
        provider = SqlDatabaseProvider(mode="synthetic", synthetic_factory=lambda _ctx: None)
        with self.assertRaises(ValueError):
            build_core_database_read_service(lambda _ctx: True, provider, None)
        service = build_core_database_read_service(lambda _ctx: True, provider, lambda _event: None)
        self.assertTrue(hasattr(service, "read_page"))


if __name__ == "__main__":
    unittest.main()
