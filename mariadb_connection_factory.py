"""Backend-only, TLS-required PyMySQL connection factory.

PyMySQL is imported lazily. Tests can inject a connect callable and an
unbuffered cursor class, so configuration can be validated without the driver
or a network connection.
"""
from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import Callable, Mapping

from sql_read_adapter import AdapterUnavailable, SqlEndpoint


@dataclass(frozen=True)
class MariaDBConnectionSettings:
    ca_file: str
    connect_timeout: int = 3
    read_timeout: int = 8
    write_timeout: int = 8

    def __post_init__(self):
        if not self.ca_file or min(self.connect_timeout, self.read_timeout,
                                   self.write_timeout) < 1:
            raise ValueError('Invalid secure connection settings')


class PyMySQLConnectionFactory:
    """Create one connection using backend-resolved credentials only.

    `credential_provider` is trusted backend code and must return user/password
    for the endpoint's credential reference. Never pass browser data here.
    """

    def __init__(self, endpoint: SqlEndpoint, credential_provider: Callable[[str], Mapping[str, str]],
                 settings: MariaDBConnectionSettings, *, connect=None, server_cursor_class=None):
        self._endpoint = endpoint
        self._credential_provider = credential_provider
        self._settings = settings
        self._connect = connect
        self._server_cursor_class = server_cursor_class

    def __call__(self, database_name: str):
        endpoint = self._endpoint
        if endpoint.driver != 'mariadb' or not endpoint.tls_required:
            raise AdapterUnavailable('Secure MariaDB endpoint required')
        if not endpoint.hostname or not (1 <= endpoint.port <= 65535) or not database_name:
            raise AdapterUnavailable('Invalid database endpoint')
        try:
            credentials = self._credential_provider(endpoint.credential_ref)
            username, password = credentials['username'], credentials['password']
            if not username or not password:
                raise ValueError

            connect = self._connect
            cursor_class = self._server_cursor_class
            if connect is None or cursor_class is None:
                import pymysql
                connect = connect or pymysql.connect
                cursor_class = cursor_class or pymysql.cursors.SSCursor

            tls = ssl.create_default_context(cafile=self._settings.ca_file)
            if tls.verify_mode != ssl.CERT_REQUIRED or not tls.check_hostname:
                raise ValueError
            return connect(
                host=endpoint.hostname, port=endpoint.port, user=username,
                password=password, database=database_name,
                ssl=tls,
                ssl_verify_cert=True, ssl_verify_identity=True,
                connect_timeout=self._settings.connect_timeout,
                read_timeout=self._settings.read_timeout,
                write_timeout=self._settings.write_timeout,
                local_infile=False, client_flag=0, cursorclass=cursor_class,
            )
        except AdapterUnavailable:
            raise
        except Exception:
            # Driver/provider exceptions can contain usernames, hosts or secrets.
            raise AdapterUnavailable('Secure database connection unavailable') from None

