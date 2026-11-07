import unittest

from database_core_authorization import (
    CoreAuthorizedDatabase, DatabaseCoreAuthorizationAdapter,
)
from database_read_service import AuthorizationRequired


DATABASE_ID = "a" * 32


class _Db:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class CoreClientsFixture:
    def __init__(self):
        self.context = {
            "user_id": "user-1",
            "client": {"id": "owner-account"},
            "access_client_id": "owner-account",
            "delegated": False,
        }
        self.permission = True
        self.calls = []

    def current_account_context(self, required=False):
        return self.context

    def connect(self):
        return _Db()

    def user_module_allowed(self, db, user_id, owner_id, access_id, module, operation):
        self.calls.append((user_id, owner_id, access_id, module, operation))
        return self.permission


class CoreDatabasesFixture:
    def __init__(self):
        self.record = {
            "id": DATABASE_ID,
            "server_id": "server-1",
            "name": "demo_schema",
            "links": [{
                "hosting_id": "hosting-1", "client_id": "owner-account",
                "client_active": 1, "visible": 1,
            }],
        }
        self.visible = True

    def records(self):
        return [self.record]

    def client_rows(self, owner_id):
        if self.visible and owner_id == "owner-account":
            return [{"id": DATABASE_ID, "hosting_ids": ["hosting-1"]}]
        return []

    def assigned_client(self, database_id):
        return "owner-account" if database_id == DATABASE_ID and self.visible else None


class DatabaseCoreAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.clients = CoreClientsFixture()
        self.databases = CoreDatabasesFixture()
        self.adapter = DatabaseCoreAuthorizationAdapter(self.clients, self.databases)

    def test_owner_access_is_resolved_from_core_context_and_catalog(self):
        context = self.adapter.resolve(DATABASE_ID)
        self.assertEqual(context, CoreAuthorizedDatabase(
            actor_id="user-1", account_id="owner-account", hosting_id="hosting-1",
            resource_id=DATABASE_ID, access_client_id="owner-account", delegated=False,
            server_id="server-1", sql_database="demo_schema", superadmin=False,
        ))
        self.assertTrue(self.adapter(context))
        self.assertEqual(self.clients.calls[-1], (
            "user-1", "owner-account", "owner-account", "databases", "view"))

    def test_explicit_delegation_uses_current_core_module_permission(self):
        self.clients.context = {
            "user_id": "delegate-user", "client": {"id": "owner-account"},
            "access_client_id": "delegate-account", "delegated": True,
        }
        context = self.adapter.resolve(DATABASE_ID)
        self.assertTrue(context.delegated)
        self.assertEqual(context.access_client_id, "delegate-account")
        self.assertEqual(self.clients.calls[-1], (
            "delegate-user", "owner-account", "delegate-account", "databases", "view"))
        self.clients.permission = False
        self.assertFalse(self.adapter(context))

    def test_permission_revocation_fails_closed_on_revalidation(self):
        context = self.adapter.resolve(DATABASE_ID)
        self.clients.permission = False
        self.assertFalse(self.adapter(context))

    def test_hosting_transfer_or_invalid_association_revokes_context(self):
        context = self.adapter.resolve(DATABASE_ID)
        self.databases.visible = False
        self.assertFalse(self.adapter(context))

    def test_other_account_and_missing_database_are_denied(self):
        self.clients.context["client"] = {"id": "other-account"}
        with self.assertRaises(AuthorizationRequired):
            self.adapter.resolve(DATABASE_ID)
        with self.assertRaises(AuthorizationRequired):
            self.adapter.resolve("b" * 32)

    def test_inconsistent_core_delegation_context_is_denied(self):
        self.clients.context.update({
            "access_client_id": "delegate-account",
            "delegated": False,
        })
        with self.assertRaises(AuthorizationRequired):
            self.adapter.resolve(DATABASE_ID)

    def test_invalid_database_id_is_not_used_as_authority(self):
        with self.assertRaises(AuthorizationRequired):
            self.adapter.resolve("../../other")
        self.assertEqual(self.clients.calls, [])

    def test_superadmin_path_requires_explicit_backend_context_provider(self):
        self.clients.current_account_context = lambda required=False: None
        with self.assertRaises(AuthorizationRequired):
            self.adapter.resolve(DATABASE_ID)

    def test_provider_descriptor_is_taken_only_from_internal_catalog(self):
        context = self.adapter.resolve(DATABASE_ID)
        self.assertEqual((context.server_id, context.sql_database),
                         ("server-1", "demo_schema"))
        self.assertFalse(hasattr(context, "password"))


if __name__ == "__main__":
    unittest.main()
