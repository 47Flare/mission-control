from __future__ import annotations

import sqlite3
import gc
import tempfile
import unittest
from pathlib import Path

from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance


class PhaseBRollbackCompatibilityTests(unittest.TestCase):
    def test_phase_a_app_boots_and_writes_legacy_service_rows_on_schema_six(self):
        with tempfile.TemporaryDirectory(prefix="core2-phase-b-rollback-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            database = root / "standalone.sqlite3"
            auth = LocalAuthStore(database, rate_limit_key=b"synthetic-rollback-key-32-bytes!!")
            actor = auth.bootstrap_admin(
                "owner@example.test", "Synthetic-Rollback-Passphrase-2032!")
            store = AdministrationStore(database)
            db = sqlite3.connect(database)
            try:
                db.execute("ALTER TABLE core_account_services ADD COLUMN catalog_service_id TEXT")
                db.execute("UPDATE core_admin_schema SET version=6")
                db.execute("CREATE TABLE core_service_catalog (id TEXT PRIMARY KEY)")
                db.execute("CREATE TABLE core_admin_operations (operation_key TEXT PRIMARY KEY)")
                db.commit()
            finally:
                db.close()
            store.require_schema()
            app = create_standalone_app(root)
            app.config.update(TESTING=True)
            self.assertEqual(app.test_client().get("/dashboard/login").status_code, 200)
            account = store.mutate(actor, "account_create", {"name":"Synthetic rollback account"})
            service = store.create_account_service(
                actor, account, "Synthetic legacy service", "support")
            self.assertEqual(service, store.snapshot()["account_services"][0]["id"])
            del app, auth, store
            gc.collect()


if __name__ == "__main__":
    unittest.main()
