import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from servers_manager.store import ActionIdempotencyConflict, InventoryStore


def server_form(name="Receipt server"):
    return {
        "name": name, "description": "synthetic", "server_type": "physical",
        "status": "active", "environment": "development", "hostname": "",
        "ip_address": "", "management_port": "", "management_protocol": "",
        "operating_system": "", "ssh_fingerprint": "", "ownership": "internal",
    }


class InventoryActionReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "inventory.sqlite3"
        self.store = InventoryStore(str(self.path))

    def execute_create(self, *, key="synthetic-create-key-0001", name="Receipt server"):
        return self.store.execute_idempotent_action(
            actor_id="synthetic-superadmin", account_id="acct_a",
            action_id="server.create", idempotency_key=key,
            parameters={"name": name},
            operation=lambda: self.store.create(server_form(name), "acct_a"),
        )

    def counts(self):
        db = sqlite3.connect(self.path)
        try:
            return (db.execute("SELECT COUNT(*) FROM servers").fetchone()[0],
                    db.execute("SELECT COUNT(*) FROM server_accounts").fetchone()[0],
                    db.execute("SELECT COUNT(*) FROM registry_outbox").fetchone()[0],
                    db.execute("SELECT COUNT(*) FROM audit_outbox").fetchone()[0],
                    db.execute("SELECT COUNT(*) FROM assistant_action_receipts").fetchone()[0])
        finally:
            db.close()

    def test_create_and_receipt_are_atomic_and_retry_returns_same_result(self):
        result, replayed = self.execute_create()
        self.assertFalse(replayed)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 1))
        retried, replayed = self.execute_create()
        self.assertTrue(replayed)
        self.assertEqual(retried, result)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 1))

    def test_same_idempotency_key_with_different_payload_conflicts(self):
        self.execute_create()
        with self.assertRaises(ActionIdempotencyConflict):
            self.execute_create(name="Different synthetic server")
        self.assertEqual(self.counts(), (1, 1, 1, 1, 1))

    def test_concurrent_same_key_creates_once(self):
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _index: self.execute_create(), range(4)))
        self.assertEqual(len({result["id"] for result, _replayed in results}), 1)
        self.assertEqual(sum(not replayed for _result, replayed in results), 1)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 1))

    def test_concurrent_same_key_creates_once(self):
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _index: self.execute_create(), range(4)))
        self.assertEqual(len({result["id"] for result, _replayed in results}), 1)
        self.assertEqual(sum(not replayed for _result, replayed in results), 1)
        self.assertEqual(self.counts(), (1, 1, 1, 1, 1))

    def test_outbox_insert_failure_rolls_back_mutation_audit_and_receipt(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("CREATE TRIGGER reject_test_outbox BEFORE INSERT ON registry_outbox "
                       "BEGIN SELECT RAISE(ABORT,'synthetic_outbox_failure'); END")
            db.commit()
        finally:
            db.close()
        with self.assertRaises(sqlite3.IntegrityError):
            self.execute_create()
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0))
        db = sqlite3.connect(self.path)
        try:
            db.execute("DROP TRIGGER reject_test_outbox")
            db.commit()
        finally:
            db.close()
        result, replayed = self.execute_create()
        self.assertFalse(replayed)
        self.assertTrue(result["id"])
        self.assertEqual(self.counts(), (1, 1, 1, 1, 1))

    def test_result_must_be_bounded_json_before_commit(self):
        with self.assertRaises(ValueError):
            self.store.execute_idempotent_action(
                actor_id="synthetic-superadmin", account_id="acct_a",
                action_id="server.create", idempotency_key="synthetic-create-key-0002",
                parameters={"name": "Receipt server"},
                operation=lambda: {"oversize": "x" * 33000},
            )
        self.assertEqual(self.counts(), (0, 0, 0, 0, 0))

    def test_schema_five_upgrades_additively_and_idempotently_to_six(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("DROP TABLE assistant_action_receipts")
            db.execute("UPDATE inventory_schema SET version=5")
            db.commit()
        finally:
            db.close()
        migrated = InventoryStore(str(self.path))
        db = migrated._connect()
        try:
            self.assertEqual(db.execute("SELECT version FROM inventory_schema").fetchone()[0], 6)
        finally:
            db.close()
        migrated = InventoryStore(str(self.path))
        db = sqlite3.connect(self.path)
        try:
            self.assertIsNotNone(db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='assistant_action_receipts'").fetchone())
            self.assertEqual(db.execute("SELECT version FROM inventory_schema").fetchone()[0], 6)
        finally:
            db.close()

if __name__ == "__main__":
    unittest.main()
