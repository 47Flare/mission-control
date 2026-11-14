"""MariaDB adapter independent from Flask and web routes."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import re
import threading

from .policy import validate_identifier
from .errors import MariaDBError
from .sql_users import MariaDBUserOperations


@dataclass(frozen=True)
class MariaDBConfig:
    server_id: str
    service_id: str
    host: str
    port: int
    username: str
    password: str = field(repr=False)
    ca_file: str
    database_prefix: str
    sql_user_prefix: str = ""
    sql_user_host: str = ""
    max_databases: int | None = None
    max_sql_users: int | None = None
    protected_databases: tuple[str, ...] = ()
    connect_timeout: int = 5
    read_timeout: int = 10
    write_timeout: int = 10
    max_concurrent: int = 4
    ssh: object | None = field(default=None, repr=False, compare=False)

    def __post_init__(self):
        if not isinstance(self.server_id, str) or not self.server_id or len(self.server_id) > 128:
            raise ValueError("server_id_invalid")
        if not isinstance(self.service_id, str) or not self.service_id or len(self.service_id) > 128:
            raise ValueError("sql_service_association_unavailable")
        if not isinstance(self.host, str) or not self.host or len(self.host) > 253:
            raise ValueError("sql_host_invalid")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("sql_port_invalid")
        if not isinstance(self.username, str) or not self.username or self.username.lower() == "root":
            raise ValueError("least_privileged_sql_user_required")
        if not isinstance(self.password, str) or not self.password:
            raise ValueError("sql_password_required")
        if not isinstance(self.ca_file, str) or not self.ca_file:
            raise ValueError("tls_ca_required")
        if not isinstance(self.database_prefix, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", self.database_prefix):
            raise ValueError("database_prefix_invalid")
        if self.sql_user_prefix and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", self.sql_user_prefix):
            raise ValueError("sql_user_prefix_invalid")
        if self.sql_user_host and not re.fullmatch(r"(?:localhost|[A-Za-z0-9][A-Za-z0-9.-]{0,252})", self.sql_user_host):
            raise ValueError("sql_user_host_invalid")
        for quota in (self.max_databases, self.max_sql_users):
            if quota is not None and (type(quota) is not int or not 0 <= quota <= 100000):
                raise ValueError("sql_quota_invalid")
        for timeout in (self.connect_timeout, self.read_timeout, self.write_timeout):
            if type(timeout) is not int or not 1 <= timeout <= 120:
                raise ValueError("sql_timeout_invalid")
        if type(self.max_concurrent) is not int or not 1 <= self.max_concurrent <= 32:
            raise ValueError("sql_concurrency_invalid")
        if self.ssh is not None:
            from .ssh_transport import SSHForwardConfig
            if not isinstance(self.ssh, SSHForwardConfig):
                raise ValueError("ssh_configuration_invalid")
        object.__setattr__(self, "protected_databases", tuple(self.protected_databases))


class MariaDBTransport:
    """Transport contract for direct TCP/TLS or an authenticated SSH tunnel."""

    def open(self, config):
        raise NotImplementedError


class PyMySQLTransport(MariaDBTransport):
    """PyMySQL transport; SSH mode delegates to the isolated forwarder."""

    def open(self, config):
        if config.ssh is not None:
            from .ssh_transport import SSHForwardingMariaDBTransport
            return SSHForwardingMariaDBTransport().open(config)
        try:
            import pymysql
        except ImportError as exc:
            raise MariaDBError("mariadb_driver_unavailable") from exc
        try:
            return pymysql.connect(
                host=config.host, port=config.port, user=config.username,
                password=config.password, connect_timeout=config.connect_timeout,
                read_timeout=config.read_timeout, write_timeout=config.write_timeout,
                autocommit=True, charset="utf8mb4", ssl_ca=config.ca_file,
                ssl_verify_cert=True, ssl_verify_identity=True,
            )
        except Exception as exc:
            number = exc.args[0] if exc.args and type(exc.args[0]) is int else None
            code = {1045: "sql_authentication_failed",
                    1698: "sql_authentication_failed",
                    2026: "sql_tls_verification_failed"}.get(number,
                                                               "sql_connection_failed")
            raise MariaDBError(code) from None


class MariaDBAdapter(MariaDBUserOperations):
    """Least-privilege administrative operations over one trusted account scope.

    The host composition must create/select this adapter from trusted account,
    service and server configuration. No web request can supply its endpoint or
    credentials. Each call gets a fresh TLS-verified connection.
    """

    def __init__(self, config, transport=None, *, semaphore=None, account_id=None,
                 service_id=None):
        if not isinstance(config, MariaDBConfig):
            raise TypeError("MariaDBConfig required")
        self.config = config
        self.transport = transport or PyMySQLTransport()
        self._semaphore = semaphore or threading.BoundedSemaphore(config.max_concurrent)
        self.account_id = account_id
        self.service_id = service_id

    @contextmanager
    def _connection(self):
        if not self._semaphore.acquire(timeout=self.config.connect_timeout):
            raise MariaDBError("sql_concurrency_limit")
        connection = None
        try:
            connection = self.transport.open(self.config)
            yield connection
        except MariaDBError:
            raise
        except Exception as exc:
            number = exc.args[0] if exc.args and type(exc.args[0]) is int else None
            code = {
                1044: "sql_permission_denied",
                1142: "sql_permission_denied",
                1227: "sql_permission_denied",
                1370: "sql_permission_denied",
                1007: "database_already_exists",
                1008: "database_not_found",
                1396: "sql_account_operation_conflict",
            }.get(number, "sql_operation_failed")
            raise MariaDBError(code) from None
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
            self._semaphore.release()

    def _allowed_name(self, name):
        name = validate_identifier(name, kind="database")
        if not name.startswith(self.config.database_prefix):
            raise MariaDBError("database_not_authorized")
        return name

    def _quote_identifier(self, name):
        return "`" + self._allowed_name(name).replace("`", "``") + "`"

    def test_connection(self):
        with self._connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                row = cursor.fetchone()
            sock = getattr(connection, "_sock", None)
            tls_version = sock.version() if callable(getattr(sock, "version", None)) else None
            cipher_info = sock.cipher() if callable(getattr(sock, "cipher", None)) else None
        if not row or int(row[0]) != 1:
            raise MariaDBError("sql_health_check_failed")
        return {"status": "ok", "server_id": self.config.server_id,
                "tls_version": tls_version,
                "tls_cipher": cipher_info[0] if cipher_info else None}

    def list_databases(self):
        with self._connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA "
                    "WHERE LEFT(SCHEMA_NAME, CHAR_LENGTH(%s))=%s ORDER BY SCHEMA_NAME",
                    (self.config.database_prefix, self.config.database_prefix),
                )
                names = [row[0] for row in cursor.fetchall()]
        return [self.get_database_metadata(name) for name in names]

    def create_database(self, name):
        quoted = self._quote_identifier(name)
        with self._connection() as connection:
            with self._provision_lock(connection):
                with connection.cursor() as cursor:
                    self._require_quota(self.config.max_databases,
                                        self._count_databases(cursor), "database")
                    cursor.execute("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=%s", (name,))
                    if cursor.fetchone():
                        raise MariaDBError("database_already_exists")
                    cursor.execute(f"CREATE DATABASE {quoted} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
        return self.get_database_metadata(name)

    def delete_database(self, name, *, confirm_name):
        if confirm_name != name:
            raise MariaDBError("explicit_name_confirmation_required")
        quoted = self._quote_identifier(name)
        if name in self.config.protected_databases:
            raise MariaDBError("database_protected")
        with self._connection() as connection:
            with self._provision_lock(connection):
                with connection.cursor() as cursor:
                    cursor.execute("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=%s", (name,))
                    if not cursor.fetchone():
                        raise MariaDBError("database_not_found")
                    cursor.execute(f"DROP DATABASE {quoted}")
        return {"name": name, "server_id": self.config.server_id, "status": "deleted"}

    def get_database_metadata(self, name):
        self._allowed_name(name)
        with self._connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT COUNT(*), COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) "
                    "FROM information_schema.TABLES WHERE TABLE_SCHEMA=%s", (name,),
                )
                row = cursor.fetchone()
                cursor.execute("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=%s", (name,))
                exists = cursor.fetchone() is not None
        if not exists:
            raise MariaDBError("database_not_found")
        return {"name": name, "server_id": self.config.server_id,
                "table_count": int(row[0]), "bytes_used": int(row[1]),
                "usage_measurable": True}


class MariaDBAdapterProvider:
    """Host-port helper resolving account/server config from trusted host state.

    A resolver may additionally expose ``server_ids_for_account(account_id)``
    and ``for_server(account_id, server_id)``. The account ID always comes from
    Core ClientContext; requested server IDs are checked against that resolver.
    """

    def __init__(self, config_for_account, transport_factory=None):
        if not callable(config_for_account):
            raise TypeError("trusted config resolver required")
        self._config_for_account = config_for_account
        self._transport_factory = transport_factory or PyMySQLTransport
        self._semaphores = {}
        self._lock = threading.Lock()

    def server_ids_for_account(self, account_id):
        # Account scope is resolved by the host, never accepted from a browser.
        enumerate_servers = getattr(self._config_for_account,
                                    "server_ids_for_account", None)
        if callable(enumerate_servers):
            ids = tuple(enumerate_servers(account_id))
            if not ids or any(not isinstance(item, str) or not item for item in ids):
                raise MariaDBError("sql_service_unavailable")
            if len(set(ids)) != len(ids):
                raise MariaDBError("sql_service_unavailable")
            return ids
        config = self._config_for_account(account_id)
        if not isinstance(config, MariaDBConfig):
            raise MariaDBError("sql_service_unavailable")
        return (config.server_id,)

    def for_server(self, account_id, server_id):
        if not isinstance(server_id, str) or server_id not in self.server_ids_for_account(account_id):
            raise MariaDBError("sql_server_not_authorized")
        resolver = getattr(self._config_for_account, "for_server", None)
        config = resolver(account_id, server_id) if callable(resolver) else self._config_for_account(account_id)
        if not isinstance(config, MariaDBConfig):
            raise MariaDBError("sql_service_unavailable")
        if config.server_id != server_id:
            raise MariaDBError("sql_server_not_authorized")
        return self._adapter(config, account_id)

    def for_account(self, account_id):
        ids = self.server_ids_for_account(account_id)
        if len(ids) != 1:
            raise MariaDBError("sql_server_selection_required")
        return self.for_server(account_id, ids[0])

    def _adapter(self, config, account_id):
        with self._lock:
            # The connection cap is shared across every account targeting the
            # same SQL server, not recreated for each HTTP request.
            semaphore = self._semaphores.get(config.server_id)
            if semaphore is None:
                semaphore = threading.BoundedSemaphore(config.max_concurrent)
                self._semaphores[config.server_id] = semaphore
        return MariaDBAdapter(config, self._transport_factory(), semaphore=semaphore,
                              account_id=account_id, service_id=config.service_id)
