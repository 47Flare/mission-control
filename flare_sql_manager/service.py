"""Validated business operations over a host-approved SQL adapter port.

The adapter must resolve account, server and service ownership server-side;
these methods intentionally never accept account IDs or connection details.
"""

from .policy import validate_identifier, validate_privileges


class SqlManagerService:
    def __init__(self, adapter):
        self._adapter = adapter

    def list_databases(self):
        return self._adapter.list_databases()

    def create_database(self, name):
        name = validate_identifier(name, kind="database")
        return self._adapter.create_database(name)

    def delete_database(self, name, *, confirm_name):
        name = validate_identifier(name, kind="database")
        if confirm_name != name:
            raise ValueError("explicit_name_confirmation_required")
        # Adapter must enforce account ownership and avoid retrying uncertain DDL.
        return self._adapter.delete_database(name, confirm_name=confirm_name)

    def create_user(self, username, password):
        username = validate_identifier(username, kind="user")
        if not isinstance(password, str) or not 16 <= len(password) <= 256:
            raise ValueError("password_length_out_of_range")
        return self._adapter.create_user(username, password)

    def grant_database_access(self, username, database, privileges):
        username = validate_identifier(username, kind="user")
        database = validate_identifier(database, kind="database")
        privileges = validate_privileges(privileges)
        return self._adapter.grant_database_access(username, database, privileges)

    def revoke_database_access(self, username, database):
        username = validate_identifier(username, kind="user")
        database = validate_identifier(database, kind="database")
        return self._adapter.revoke_database_access(username, database)
