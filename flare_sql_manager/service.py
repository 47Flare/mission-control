"""Validated business operations over a host-approved SQL adapter port.

The adapter must resolve account, server and service ownership server-side;
these methods intentionally never accept account IDs or connection details.
"""

import secrets

from .policy import validate_identifier, validate_privileges
from .audit import emit_sql_event


class SqlManagerService:
    def __init__(self, adapter, audit=None):
        self._adapter = adapter
        self._audit = audit

    def _user_operation(self, event, operation, *, uncertain_on_error=False,
                        audit_required=False, audit=True):
        if audit:
            emit_sql_event(self._audit, event, "pending", required=audit_required,
                           operation=event.rsplit(".", 1)[-1])
        try:
            result = operation()
        except Exception:
            if audit:
                emit_sql_event(self._audit, event,
                               "uncertain" if uncertain_on_error else "failed",
                               required=audit_required,
                               operation=event.rsplit(".", 1)[-1],
                               operation_completed=uncertain_on_error)
            raise
        if audit:
            emit_sql_event(self._audit, event, "success", required=audit_required,
                           operation=event.rsplit(".", 1)[-1], operation_completed=True)
        return result

    def list_databases(self):
        return self._adapter.list_databases()

    def get_database_metadata(self, name):
        name = validate_identifier(name, kind="database")
        return self._adapter.get_database_metadata(name)

    def create_database(self, name):
        name = validate_identifier(name, kind="database")
        return self._user_operation("sql_manager.database_create",
                                    lambda: self._adapter.create_database(name),
                                    uncertain_on_error=True, audit_required=True)

    def delete_database(self, name, *, confirm_name):
        name = validate_identifier(name, kind="database")
        if confirm_name != name:
            raise ValueError("explicit_name_confirmation_required")
        # Adapter must enforce account ownership and avoid retrying uncertain DDL.
        return self._user_operation(
            "sql_manager.database_delete",
            lambda: self._adapter.delete_database(name, confirm_name=confirm_name),
            uncertain_on_error=True, audit_required=True)

    def create_user(self, username, password=None):
        username = validate_identifier(username, kind="user")
        generated = password is None
        if generated:
            password = secrets.token_urlsafe(32)
        if not isinstance(password, str) or not 16 <= len(password) <= 256:
            raise ValueError("password_length_out_of_range")
        result = self._user_operation(
            "sql_manager.sql_user_create",
            lambda: self._adapter.create_sql_user(username, password),
            uncertain_on_error=True, audit_required=True)
        return ({**result, "generated_password": password, "show_once": True}
                if generated else result)

    def list_users(self):
        return self._user_operation("sql_manager.sql_user_list",
                                    self._adapter.list_sql_users)

    def overview(self):
        databases = self._adapter.list_databases()
        users = self._adapter.list_sql_users()
        config = getattr(self._adapter, "config", None)
        storage_measurable = bool(databases) and all(
            item.get("usage_measurable") is True
            and type(item.get("bytes_used")) is int
            and item["bytes_used"] >= 0
            for item in databases
        )
        return {
            "databases": databases,
            "users": users,
            "server_id": getattr(config, "server_id",
                                  getattr(self._adapter, "server_id", "unavailable")),
            "database_limit": getattr(config, "max_databases", None),
            "user_limit": getattr(config, "max_sql_users", None),
            "storage_bytes": (sum(item["bytes_used"] for item in databases)
                              if storage_measurable else None),
            "storage_measurable": storage_measurable,
        }

    def test_connection(self):
        return self._user_operation("sql_manager.connection_test",
                                    self._adapter.test_connection)

    def delete_user(self, username):
        username = validate_identifier(username, kind="user")
        return self._user_operation(
            "sql_manager.sql_user_delete",
            lambda: self._adapter.delete_sql_user(username), uncertain_on_error=True,
            audit_required=True)

    def rotate_user_password(self, username, password=None):
        username = validate_identifier(username, kind="user")
        generated = password is None
        if generated:
            password = secrets.token_urlsafe(32)
        if not isinstance(password, str) or not 16 <= len(password) <= 256:
            raise ValueError("password_length_out_of_range")
        result = self._user_operation(
            "sql_manager.sql_user_password_rotate",
            lambda: self._adapter.rotate_sql_password(username, password),
            uncertain_on_error=True, audit_required=True)
        return ({**result, "generated_password": password, "show_once": True}
                if generated else result)

    def grant_database_access(self, username, database, privileges):
        username = validate_identifier(username, kind="user")
        database = validate_identifier(database, kind="database")
        privileges = validate_privileges(privileges)
        return self._user_operation(
            "sql_manager.sql_user_database_grant",
            lambda: self._adapter.grant_database_access(username, database, privileges),
            uncertain_on_error=True, audit_required=True)

    def revoke_database_access(self, username, database):
        username = validate_identifier(username, kind="user")
        database = validate_identifier(database, kind="database")
        return self._user_operation(
            "sql_manager.sql_user_database_revoke",
            lambda: self._adapter.revoke_database_access(username, database),
            uncertain_on_error=True, audit_required=True)

    def get_database_privileges(self, username, database):
        username = validate_identifier(username, kind="user")
        database = validate_identifier(database, kind="database")
        return self._user_operation(
            "sql_manager.sql_user_privileges_read",
            lambda: self._adapter.get_sql_user_privileges(username, database), audit=False)

    def set_database_privileges(self, username, database, privileges):
        username = validate_identifier(username, kind="user")
        database = validate_identifier(database, kind="database")
        privileges = validate_privileges(privileges) if privileges else ()
        return self._user_operation(
            "sql_manager.sql_user_privileges_update",
            lambda: self._adapter.set_database_privileges(username, database, privileges),
            uncertain_on_error=True, audit_required=True)
