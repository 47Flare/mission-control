"""MariaDB SQL user operations and account-scoped provisioning quota lock."""

from contextlib import contextmanager
import hashlib
import ipaddress
import re

from .errors import MariaDBError
from .policy import validate_identifier, validate_privileges


class MariaDBUserOperations:
    """Mixin for MariaDBAdapter; all target hosts come from trusted config."""

    def _provision_lock(self, connection):
        if not isinstance(self.account_id, str) or not self.account_id:
            raise MariaDBError("sql_account_context_required")
        lock_id = hashlib.sha256(
            f"47flare:{self.config.server_id}:{self.config.database_prefix}:provision".encode()
        ).hexdigest()[:40]
        lock_name = "47flare-sql-" + lock_id

        @contextmanager
        def held():
            with connection.cursor() as cursor:
                cursor.execute("SELECT GET_LOCK(%s, %s)",
                               (lock_name, self.config.connect_timeout))
                row = cursor.fetchone()
            if not row or row[0] != 1:
                raise MariaDBError("sql_quota_lock_unavailable")
            try:
                yield
            finally:
                try:
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT RELEASE_LOCK(%s)", (lock_name,))
                except Exception:
                    # Closing this connection also releases its advisory lock.
                    pass
        return held()

    @staticmethod
    def _require_quota(limit, used, kind):
        if limit is None:
            raise MariaDBError(f"{kind}_quota_not_configured")
        if used >= limit:
            raise MariaDBError(f"{kind}_quota_reached")

    def _count_databases(self, cursor):
        cursor.execute(
            "SELECT COUNT(*) FROM information_schema.SCHEMATA "
            "WHERE LEFT(SCHEMA_NAME, CHAR_LENGTH(%s))=%s",
            (self.config.database_prefix, self.config.database_prefix),
        )
        return int(cursor.fetchone()[0])

    def _count_users(self, cursor):
        if not self.config.sql_user_prefix:
            raise MariaDBError("sql_user_prefix_not_configured")
        cursor.execute(
            "SELECT COUNT(DISTINCT User) FROM mysql.user "
            "WHERE LEFT(User, CHAR_LENGTH(%s))=%s AND Host=%s",
            (self.config.sql_user_prefix, self.config.sql_user_prefix,
             self.config.sql_user_host),
        )
        return int(cursor.fetchone()[0])

    def _validate_sql_user(self, username):
        username = validate_identifier(username, kind="user")
        if (not self.config.sql_user_prefix
                or not username.startswith(self.config.sql_user_prefix)):
            raise MariaDBError("sql_user_not_authorized")
        if not self.config.sql_user_host:
            raise MariaDBError("sql_user_host_not_configured")
        return username, self.config.sql_user_host

    def _quote_db_user(self, username, host):
        # Identifiers are ASCII allowlisted; the connection host is trusted config.
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}", username):
            raise MariaDBError("sql_user_not_authorized")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host != "localhost" and not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host):
                raise MariaDBError("sql_user_host_not_authorized")
        return username, host

    def _sql_user_exists(self, cursor, username, host):
        cursor.execute("SELECT 1 FROM mysql.user WHERE User=%s AND Host=%s",
                       (username, host))
        return cursor.fetchone() is not None

    def list_sql_users(self):
        if not self.config.sql_user_prefix or not self.config.sql_user_host:
            raise MariaDBError("sql_user_policy_not_configured")
        with self._connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT User, Host FROM mysql.user "
                    "WHERE LEFT(User, CHAR_LENGTH(%s))=%s AND Host=%s ORDER BY User",
                    (self.config.sql_user_prefix, self.config.sql_user_prefix,
                     self.config.sql_user_host),
                )
                return [{"username": row[0], "host": row[1]}
                        for row in cursor.fetchall()]

    def create_sql_user(self, username, password):
        username, host = self._validate_sql_user(username)
        self._quote_db_user(username, host)
        if not isinstance(password, str) or not 16 <= len(password) <= 256:
            raise MariaDBError("password_length_out_of_range")
        with self._connection() as connection:
            with self._provision_lock(connection):
                with connection.cursor() as cursor:
                    self._require_quota(self.config.max_sql_users,
                                        self._count_users(cursor), "sql_user")
                    if self._sql_user_exists(cursor, username, host):
                        raise MariaDBError("sql_user_already_exists")
                    cursor.execute("CREATE USER %s@%s IDENTIFIED BY %s",
                                   (username, host, password))
        return {"username": username, "host": host, "status": "created"}

    def delete_sql_user(self, username):
        username, host = self._validate_sql_user(username)
        with self._connection() as connection:
            with self._provision_lock(connection):
                with connection.cursor() as cursor:
                    if not self._sql_user_exists(cursor, username, host):
                        raise MariaDBError("sql_user_not_found")
                    cursor.execute("DROP USER %s@%s", (username, host))
        return {"username": username, "host": host, "status": "deleted"}

    def rotate_sql_password(self, username, password):
        username, host = self._validate_sql_user(username)
        if not isinstance(password, str) or not 16 <= len(password) <= 256:
            raise MariaDBError("password_length_out_of_range")
        with self._connection() as connection:
            with connection.cursor() as cursor:
                if not self._sql_user_exists(cursor, username, host):
                    raise MariaDBError("sql_user_not_found")
                cursor.execute("ALTER USER %s@%s IDENTIFIED BY %s",
                               (username, host, password))
        return {"username": username, "host": host, "status": "password_rotated"}

    def _require_owned_database(self, cursor, database):
        database = self._allowed_name(database)
        cursor.execute("SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=%s",
                       (database,))
        if cursor.fetchone() is None:
            raise MariaDBError("database_not_found")
        return database

    def _privileges_for_connection(self, connection, username, database):
        username, host = self._validate_sql_user(username)
        self._quote_db_user(username, host)
        grantee = f"'{username}'@'{host}'"
        with connection.cursor() as cursor:
            if not self._sql_user_exists(cursor, username, host):
                raise MariaDBError("sql_user_not_found")
            database = self._require_owned_database(cursor, database)
            cursor.execute(
                "SELECT PRIVILEGE_TYPE FROM information_schema.USER_PRIVILEGES "
                "WHERE GRANTEE=%s AND PRIVILEGE_TYPE<>'USAGE'", (grantee,))
            if cursor.fetchall():
                raise MariaDBError("sql_user_global_privilege_detected")
            cursor.execute(
                "SELECT PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.SCHEMA_PRIVILEGES "
                "WHERE GRANTEE=%s AND TABLE_SCHEMA=%s", (grantee, database))
            rows = cursor.fetchall()
        if any(str(row[1]).upper() == "YES" for row in rows):
            raise MariaDBError("sql_user_grant_option_detected")
        try:
            result = validate_privileges([row[0] for row in rows]) if rows else ()
        except ValueError as exc:
            raise MariaDBError("sql_user_privilege_outside_policy") from None
        return database, username, host, result

    def get_sql_user_privileges(self, username, database):
        with self._connection() as connection:
            database, username, host, privileges = self._privileges_for_connection(
                connection, username, database)
        return {"username": username, "host": host, "database": database,
                "privileges": list(privileges)}

    def grant_database_access(self, username, database, privileges):
        privileges = validate_privileges(privileges)
        quoted = self._quote_identifier(database)
        with self._connection() as connection:
            database, username, host, _ = self._privileges_for_connection(
                connection, username, database)
            names = ", ".join(privileges)
            with connection.cursor() as cursor:
                cursor.execute(f"GRANT {names} ON {quoted}.* TO %s@%s",
                               (username, host))
        return {"username": username, "host": host, "database": database,
                "privileges": list(privileges)}

    def set_database_privileges(self, username, database, privileges):
        privileges = validate_privileges(privileges)
        with self._connection() as connection:
            with self._provision_lock(connection):
                database, username, host, current = self._privileges_for_connection(
                    connection, username, database)
                quoted = self._quote_identifier(database)
                with connection.cursor() as cursor:
                    if current:
                        cursor.execute(
                            f"REVOKE ALL PRIVILEGES ON {quoted}.* FROM %s@%s",
                            (username, host))
                    names = ", ".join(privileges)
                    cursor.execute(f"GRANT {names} ON {quoted}.* TO %s@%s",
                                   (username, host))
        return {"username": username, "host": host, "database": database,
                "privileges": list(privileges)}

    def revoke_database_access(self, username, database):
        with self._connection() as connection:
            with self._provision_lock(connection):
                database, username, host, current = self._privileges_for_connection(
                    connection, username, database)
                if current:
                    quoted = self._quote_identifier(database)
                    with connection.cursor() as cursor:
                        cursor.execute(
                            f"REVOKE ALL PRIVILEGES ON {quoted}.* FROM %s@%s",
                            (username, host))
        return {"username": username, "host": host, "database": database,
                "privileges": []}
