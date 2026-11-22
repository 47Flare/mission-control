"""MariaDB SQL user operations and account-scoped provisioning quota lock."""

from contextlib import contextmanager
import hashlib
import ipaddress
import re

from .errors import MariaDBError
from .policy import validate_identifier, validate_privileges


class MariaDBUserOperations:
    """Mixin for MariaDBAdapter; all target hosts come from trusted config."""

    _GLOBAL_PRIVILEGE_COLUMNS = (
        "Select_priv", "Insert_priv", "Update_priv", "Delete_priv", "Create_priv",
        "Drop_priv", "Reload_priv", "Shutdown_priv", "Process_priv", "File_priv",
        "Grant_priv", "References_priv", "Index_priv", "Alter_priv", "Show_db_priv",
        "Super_priv", "Create_tmp_table_priv", "Lock_tables_priv", "Execute_priv",
        "Repl_slave_priv", "Repl_client_priv", "Create_view_priv", "Show_view_priv",
        "Create_routine_priv", "Alter_routine_priv", "Create_user_priv", "Event_priv",
        "Trigger_priv",
    )
    _DATABASE_PRIVILEGE_COLUMNS = (
        ("Select_priv", "SELECT"), ("Insert_priv", "INSERT"),
        ("Update_priv", "UPDATE"), ("Delete_priv", "DELETE"),
        ("Create_priv", "CREATE"), ("Drop_priv", "DROP"),
        ("References_priv", "REFERENCES"), ("Index_priv", "INDEX"),
        ("Alter_priv", "ALTER"), ("Show_view_priv", "SHOW VIEW"),
        ("Trigger_priv", "TRIGGER"),
    )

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
            "WHERE LEFT(User, CHAR_LENGTH(%s))=%s AND Host=%s "
            "AND LOWER(LEFT(User, CHAR_LENGTH(%s)))<>LOWER(%s)",
            (self.config.sql_user_prefix, self.config.sql_user_prefix,
             self.config.sql_user_host, self.config.sql_user_prefix + "pma",
             self.config.sql_user_prefix + "pma"),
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

    def _is_reserved_signon_user(self, username):
        prefix = self.config.sql_user_prefix
        return bool(prefix) and username.casefold().startswith((prefix + "pma").casefold())

    def _validate_client_sql_user(self, username):
        username, host = self._validate_sql_user(username)
        if self._is_reserved_signon_user(username):
            raise MariaDBError("temporary_sql_user_reserved")
        return username, host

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
                    "WHERE LEFT(User, CHAR_LENGTH(%s))=%s AND Host=%s "
                    "AND LOWER(LEFT(User, CHAR_LENGTH(%s)))<>LOWER(%s) ORDER BY User",
                    (self.config.sql_user_prefix, self.config.sql_user_prefix,
                     self.config.sql_user_host, self.config.sql_user_prefix + "pma",
                     self.config.sql_user_prefix + "pma"),
                )
                return [{"username": row[0], "host": row[1]}
                        for row in cursor.fetchall()]

    def create_sql_user(self, username, password):
        username, host = self._validate_sql_user(username)
        if self._is_reserved_signon_user(username):
            raise MariaDBError("temporary_sql_user_reserved")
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
        username, host = self._validate_client_sql_user(username)
        with self._connection() as connection:
            with self._provision_lock(connection):
                with connection.cursor() as cursor:
                    if not self._sql_user_exists(cursor, username, host):
                        raise MariaDBError("sql_user_not_found")
                    cursor.execute("DROP USER %s@%s", (username, host))
        return {"username": username, "host": host, "status": "deleted"}

    def create_signon_user(self, username, password):
        """Create a reserved broker principal that requires TLS at MariaDB."""
        username, host = self._validate_sql_user(username)
        if re.fullmatch(re.escape(self.config.sql_user_prefix) + r"pma[0-9a-f]{20}", username) is None:
            raise MariaDBError("temporary_sql_user_required")
        if not isinstance(password, str) or not 32 <= len(password) <= 256:
            raise MariaDBError("password_length_out_of_range")
        with self._connection() as connection:
            with connection.cursor() as cursor:
                if self._sql_user_exists(cursor, username, host):
                    raise MariaDBError("sql_user_already_exists")
                cursor.execute("CREATE USER %s@%s IDENTIFIED BY %s REQUIRE SSL",
                               (username, host, password))
        return {"username": username, "host": host, "status": "created"}

    def revoke_temporary_user(self, username):
        """Kill sessions and drop only a broker-shaped temporary account.

        This is intentionally distinct from client user deletion. A caller
        cannot use it to remove an arbitrary account or another account's SQL
        user; the reserved ``pma`` suffix and configured host are mandatory.
        """
        username, host = self._validate_sql_user(username)
        if re.fullmatch(re.escape(self.config.sql_user_prefix) + r"pma[0-9a-f]{20}", username) is None:
            raise MariaDBError("temporary_sql_user_required")
        with self._connection() as connection:
            with connection.cursor() as cursor:
                # Lock first to prevent a reconnect racing the session kill.
                # MariaDB 10.4+ supports ACCOUNT LOCK; fail closed if the
                # configured server cannot enforce this revocation barrier.
                if self._sql_user_exists(cursor, username, host):
                    cursor.execute("ALTER USER %s@%s ACCOUNT LOCK", (username, host))
                # PROCESSLIST.HOST is the client's origin, not the account's
                # MariaDB Host column. The generated temporary username is
                # unique and reserved to this broker, so select by that exact
                # principal and kill every existing connection before DROP.
                cursor.execute("SELECT ID FROM information_schema.PROCESSLIST WHERE USER=%s",
                               (username,))
                process_ids = [int(row[0]) for row in cursor.fetchall()]
                for process_id in process_ids:
                    if process_id > 0:
                        cursor.execute(f"KILL CONNECTION {process_id}")
                if self._sql_user_exists(cursor, username, host):
                    cursor.execute("DROP USER %s@%s", (username, host))
        return {"username": username, "host": host, "status": "revoked"}

    def rotate_sql_password(self, username, password):
        username, host = self._validate_client_sql_user(username)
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

    def _privileges_for_connection(self, connection, username, database, *, allow_signon_user=False):
        if allow_signon_user:
            username, host = self._validate_sql_user(username)
            if re.fullmatch(re.escape(self.config.sql_user_prefix) + r"pma[0-9a-f]{20}",
                            username) is None:
                raise MariaDBError("temporary_sql_user_required")
        else:
            username, host = self._validate_client_sql_user(username)
        self._quote_db_user(username, host)
        with connection.cursor() as cursor:
            if not self._sql_user_exists(cursor, username, host):
                raise MariaDBError("sql_user_not_found")
            database = self._require_owned_database(cursor, database)
            global_columns = ", ".join((*self._GLOBAL_PRIVILEGE_COLUMNS,
                                         "Create_tablespace_priv", "Delete_history_priv"))
            cursor.execute(
                f"SELECT {global_columns} FROM mysql.user WHERE User=%s AND Host=%s",
                (username, host))
            global_row = cursor.fetchone()
            if global_row is None:
                raise MariaDBError("sql_user_not_found")
            if any(str(value).upper() == "Y" for value in global_row):
                raise MariaDBError("sql_user_global_privilege_detected")
            for table in ("tables_priv", "columns_priv", "procs_priv"):
                cursor.execute(f"SELECT 1 FROM mysql.{table} WHERE User=%s AND Host=%s LIMIT 1",
                               (username, host))
                if cursor.fetchone():
                    raise MariaDBError("sql_user_privilege_outside_policy")
            db_columns = ", ".join(column for column, _ in self._DATABASE_PRIVILEGE_COLUMNS)
            cursor.execute(
                f"SELECT Db, Grant_priv, {db_columns} FROM mysql.db "
                "WHERE User=%s AND Host=%s", (username, host))
            db_rows = cursor.fetchall()
        current = set()
        for row in db_rows:
            grant_database = self._literal_grant_database(str(row[0]))
            if not grant_database.startswith(self.config.database_prefix):
                raise MariaDBError("sql_user_privilege_outside_policy")
            if str(row[1]).upper() == "Y":
                raise MariaDBError("sql_user_grant_option_detected")
            names = {privilege for (_column, privilege), value
                     in zip(self._DATABASE_PRIVILEGE_COLUMNS, row[2:])
                     if str(value).upper() == "Y"}
            try:
                validated = validate_privileges(names) if names else ()
            except ValueError:
                raise MariaDBError("sql_user_privilege_outside_policy") from None
            if grant_database == database:
                current.update(validated)
        return database, username, host, tuple(sorted(current))

    def _literal_grant_database(self, value):
        """Reject grant-table wildcards and decode escaped literal names."""
        output = []
        escaped = False
        for char in value:
            if escaped:
                if char not in {"\\", "%", "_"}:
                    raise MariaDBError("sql_user_privilege_outside_policy")
                output.append(char)
                escaped = False
            elif char == "\\":
                escaped = True
            elif char in {"%", "_"}:
                raise MariaDBError("sql_user_privilege_outside_policy")
            else:
                output.append(char)
        if escaped:
            raise MariaDBError("sql_user_privilege_outside_policy")
        return validate_identifier("".join(output), kind="database")

    def get_sql_user_privileges(self, username, database):
        with self._connection() as connection:
            database, username, host, privileges = self._privileges_for_connection(
                connection, username, database)
        return {"username": username, "host": host, "database": database,
                "privileges": list(privileges)}

    def grant_database_access(self, username, database, privileges):
        privileges = validate_privileges(privileges)
        database = self._allowed_name(database)
        quoted = self._grant_identifier(database)
        with self._connection() as connection:
            database, username, host, _ = self._privileges_for_connection(
                connection, username, database)
            names = ", ".join(privileges)
            with connection.cursor() as cursor:
                cursor.execute(f"GRANT {names} ON {quoted}.* TO %s@%s",
                               (username, host))
        return {"username": username, "host": host, "database": database,
                "privileges": list(privileges)}

    def _set_database_privileges(self, username, database, privileges, *, allow_signon_user=False):
        privileges = validate_privileges(privileges) if privileges else ()
        with self._connection() as connection:
            with self._provision_lock(connection):
                database, username, host, current = self._privileges_for_connection(
                    connection, username, database, allow_signon_user=allow_signon_user)
                quoted = self._grant_identifier(database)
                with connection.cursor() as cursor:
                    if current:
                        for privilege in current:
                            cursor.execute(
                                f"REVOKE {privilege} ON {quoted}.* FROM %s@%s",
                                (username, host))
                    if privileges:
                        names = ", ".join(privileges)
                        cursor.execute(f"GRANT {names} ON {quoted}.* TO %s@%s",
                                       (username, host))
        return {"username": username, "host": host, "database": database,
                "privileges": list(privileges)}

    def set_database_privileges(self, username, database, privileges):
        return self._set_database_privileges(username, database, privileges)

    def set_signon_database_privileges(self, username, database, privileges):
        username = validate_identifier(username, kind="user")
        if re.fullmatch(re.escape(self.config.sql_user_prefix) + r"pma[0-9a-f]{20}",
                        username) is None:
            raise MariaDBError("temporary_sql_user_required")
        privileges = validate_privileges(privileges) if privileges else ()
        if not set(privileges).issubset({"SELECT", "SHOW VIEW"}):
            raise MariaDBError("temporary_sql_privilege_not_allowed")
        return self._set_database_privileges(
            username, database, privileges, allow_signon_user=True)

    def set_signon_write_database_privileges(self, username, database, privileges):
        """Set bounded write grants for one exact broker-owned temporary user."""
        username = validate_identifier(username, kind="user")
        if re.fullmatch(re.escape(self.config.sql_user_prefix) + r"pma[0-9a-f]{20}",
                        username) is None:
            raise MariaDBError("temporary_sql_user_required")
        privileges = validate_privileges(privileges) if privileges else ()
        allowed = {"SELECT", "SHOW VIEW", "INSERT", "UPDATE", "DELETE",
                   "CREATE", "ALTER", "DROP", "INDEX"}
        if not set(privileges).issubset(allowed):
            raise MariaDBError("temporary_sql_privilege_not_allowed")
        return self._set_database_privileges(
            username, database, privileges, allow_signon_user=True)

    def revoke_database_access(self, username, database):
        with self._connection() as connection:
            with self._provision_lock(connection):
                database, username, host, current = self._privileges_for_connection(
                    connection, username, database)
                if current:
                    quoted = self._grant_identifier(database)
                    with connection.cursor() as cursor:
                        for privilege in current:
                            cursor.execute(
                                f"REVOKE {privilege} ON {quoted}.* FROM %s@%s",
                                (username, host))
        return {"username": username, "host": host, "database": database,
                "privileges": []}

    def _grant_identifier(self, database):
        database = self._allowed_name(database)
        escaped = database.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return "`" + escaped.replace("`", "``") + "`"
