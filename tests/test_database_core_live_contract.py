"""Synthetic integration checks against the current Core authorization APIs."""
import json
import unittest
from contextlib import contextmanager

import test_panel as panel
from flask import session

from database_core_authorization import DatabaseCoreAuthorizationAdapter
from database_provider import SqlDatabaseProvider, build_core_database_read_service
from database_read_audit import CoreDatabaseReadAudit
from sql_read_adapter import FakeReadOnlySqlAdapter


DATABASE_ID = "d" * 32


class DatabaseCoreLiveContractTests(unittest.TestCase):
    def setUp(self):
        panel.prepare()
        panel.set_client_permission(panel.CA, "databases", can_view=True)
        with panel.app.app_context(), panel.clients.connect() as db:
            db.execute("DELETE FROM database_hostings WHERE database_id=?", (DATABASE_ID,))
            db.execute("DELETE FROM database_audit WHERE database_id=?", (DATABASE_ID,))
            db.execute("DELETE FROM database_catalog WHERE id=?", (DATABASE_ID,))
            db.execute(
                "INSERT INTO database_catalog(id,server_id,name,engine,version,"
                "technical_user,size_bytes,storage_engines,observed_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (DATABASE_ID, panel.servers.SHARED, "synthetic_schema", "MariaDB",
                 "10.11", None, None, "", panel.NOW),
            )
            db.execute(
                "INSERT INTO database_hostings(database_id,hosting_id,visible) VALUES(?,?,1)",
                (DATABASE_ID, panel.ONE),
            )
        self.authorizer = DatabaseCoreAuthorizationAdapter.from_core()

    def tearDown(self):
        with panel.app.app_context(), panel.clients.connect() as db:
            db.execute("DELETE FROM database_hostings WHERE database_id=?", (DATABASE_ID,))
            db.execute("DELETE FROM database_audit WHERE database_id=?", (DATABASE_ID,))
            db.execute("DELETE FROM database_catalog WHERE id=?", (DATABASE_ID,))

    @contextmanager
    def _authenticated_core_request(self):
        # Build the same legacy signed-session fields used by the project's
        # test_client helper, then exercise the real Core upgrade/revalidation.
        with panel.app.test_request_context("/synthetic-core-contract"):
            session.update({
                "client_id": panel.CA,
                "client_sub": "subject-a",
                "client_version": 1,
            })
            yield

    def test_real_core_context_permission_and_catalog_resolve_synthetic_database(self):
        with self._authenticated_core_request():
            context = self.authorizer.resolve(DATABASE_ID)
            self.assertEqual(context.actor_id, panel.user_for_client(panel.CA))
            self.assertEqual(context.account_id, panel.CA)
            self.assertEqual(context.hosting_id, panel.ONE)
            self.assertEqual(context.sql_database, "synthetic_schema")
            self.assertTrue(self.authorizer(context))

    def test_core_authorization_service_synthetic_provider_and_audit_work_together(self):
        opened = []

        def synthetic_factory(_context):
            opened.append(True)
            return FakeReadOnlySqlAdapter({"synthetic_rows": {
                "columns": [{"name": "id", "type": "INTEGER", "primary_key": True}],
                "rows": [{"id": 1}],
            }})

        service = build_core_database_read_service(
            self.authorizer,
            SqlDatabaseProvider(mode="synthetic", synthetic_factory=synthetic_factory),
            CoreDatabaseReadAudit(panel.clients),
        )
        with self._authenticated_core_request():
            context = self.authorizer.resolve(DATABASE_ID)
            self.assertEqual(service.list_tables(context), ("synthetic_rows",))
            self.assertEqual(service.read_page(context, "synthetic_rows"), ({"id": 1},))

        with panel.app.app_context(), panel.clients.connect() as db:
            events = db.execute(
                "SELECT action,actor,hosting_id,detail FROM database_audit "
                "WHERE database_id=? ORDER BY id",
                (DATABASE_ID,),
            ).fetchall()
        self.assertEqual(len(opened), 2)
        self.assertEqual([event[0] for event in events], [
            "sql_read_list_tables_success", "sql_read_read_page_success",
        ])
        self.assertTrue(all(event[1] == panel.user_for_client(panel.CA) for event in events))
        self.assertTrue(all(event[2] == panel.ONE for event in events))
        self.assertTrue(all(json.loads(event[3]) == {
            "account_id": panel.CA, "result": "success",
        } for event in events))

    def test_core_permission_revocation_invalidates_resolved_context(self):
        with self._authenticated_core_request():
            context = self.authorizer.resolve(DATABASE_ID)
        with panel.app.app_context(), panel.clients.connect() as db:
            db.execute(
                "UPDATE user_client_module_permissions SET can_view=0,can_manage=0 "
                "WHERE client_id=? AND module='databases'",
                (panel.CA,),
            )
        with self._authenticated_core_request():
            self.assertFalse(self.authorizer(context))

    def test_core_delegation_revocation_and_hosting_transfer_invalidate_context(self):
        panel.set_client_permission(panel.CB, "databases", can_view=True)
        with panel.app.app_context(), panel.clients.connect() as db:
            db.execute(
                "INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,"
                "can_view,can_manage,granted_at,granted_by,updated_at,updated_by) "
                "VALUES(?,?,'databases',1,0,?,?,?,?)",
                (panel.CA, panel.CB, panel.NOW, "synthetic-admin", panel.NOW, "synthetic-admin"),
            )
            user_id = panel.user_for_client(panel.CB)
            identity_id = db.execute(
                "SELECT id FROM user_identities WHERE user_id=? AND subject=?",
                (user_id, "subject-b"),
            ).fetchone()["id"]

        with panel.app.test_request_context("/synthetic-core-contract"):
            session.update({"user_id": user_id, "identity_id": identity_id})
            panel.clients.set_user_context(user_id, panel.CA, panel.CB)
            delegated = self.authorizer.resolve(DATABASE_ID)
            self.assertTrue(delegated.delegated)
            self.assertEqual(delegated.account_id, panel.CA)
            self.assertEqual(delegated.access_client_id, panel.CB)
            self.assertTrue(self.authorizer(delegated))

        with panel.app.app_context(), panel.clients.connect() as db:
            db.execute(
                "DELETE FROM client_delegations WHERE owner_client_id=? "
                "AND delegate_client_id=? AND module='databases'",
                (panel.CA, panel.CB),
            )
        with panel.app.test_request_context("/synthetic-core-contract"):
            session.update({"user_id": user_id, "identity_id": identity_id,
                            "context_client_id": panel.CA, "access_client_id": panel.CB})
            self.assertFalse(self.authorizer(delegated))

        with self._authenticated_core_request():
            owner_context = self.authorizer.resolve(DATABASE_ID)
        with panel.app.app_context(), panel.clients.connect() as db:
            db.execute("UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?",
                       (panel.CB, panel.ONE))
        with self._authenticated_core_request():
            self.assertFalse(self.authorizer(owner_context))


if __name__ == "__main__":
    unittest.main()
