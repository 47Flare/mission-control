from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
from types import SimpleNamespace

from servers_manager.application import InventoryApplication
from servers_manager.store import InventoryStore, InventoryValidationError


@dataclass(frozen=True)
class Target:
    slot: str
    kind: str
    resource_type: str
    resource_id: str
    account_id: str
    service_id: str
    resource_revision: int | None
    service_revision: str
    edge_id: str | None
    edge_revision: int


@dataclass(frozen=True)
class AuthorizedActionTargets:
    source: Target
    destination: Target


def targets_a_to_b():
    return AuthorizedActionTargets(
        source=Target("source", "resource", "hosting", "res_synthetic_a", "acct_a",
                      "svc_hosting_a", 7, "service-rev-3", "edge_owner_a", 4),
        destination=Target("destination", "account", "account", "acct_b", "acct_b",
                           "svc_hosting_b", None, "service-rev-2", None, 0),
    )


class ResourceAccountEdgeCommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "inventory.sqlite3")
        self.store = InventoryStore(self.path)
        self.resources = SimpleNamespace(
            apply_resource_account_edge_handoff=lambda *_: self.fail("Registry must not be called"),
            resource_account_edge_receipt=lambda *_: self.fail("receipt lookup is not composed"),
        )
        self.app = InventoryApplication(
            store=self.store, resources=self.resources, account_directory=None,
            account_resolver=None, audit_sink=None, action_context_provider=lambda: None)
        self.command_id = "cmd_synthetic_000000000001"
        self.digest = "a" * 64

    def execute(self, *, command_id=None, digest=None, targets=None):
        return self.app.execute_account_edge_command(
            command_id=command_id or self.command_id,
            binding_digest=digest or self.digest,
            targets=targets or targets_a_to_b(),
            action="servers-manager.inventory.associate",
        )

    def _rows(self):
        db = sqlite3.connect(self.path)
        try:
            command = db.execute(
                "SELECT command_id,binding_digest,payload_hash,status,reason_code "
                "FROM resource_account_edge_commands").fetchall()
            outbox = db.execute(
                "SELECT command_id,payload_json,status FROM resource_account_edge_outbox").fetchall()
            return command, outbox
        finally:
            db.close()

    def test_persists_pending_receipt_and_outbox_atomically_without_registry_or_inventory_write(self):
        before = self.store.list_databases()
        receipt = self.execute()
        commands, outbox = self._rows()
        self.assertEqual(receipt.status, "pending")
        self.assertEqual(receipt.reason_code, "core_receipt_reconciliation_required")
        self.assertFalse(receipt.replayed)
        self.assertNotIn(self.command_id, repr(receipt))
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)
        self.assertEqual(commands[0][0], self.command_id)
        self.assertEqual(commands[0][3], "pending")
        self.assertEqual(outbox[0][0], self.command_id)
        self.assertEqual(outbox[0][2], "pending")
        payload = json.loads(outbox[0][1])
        self.assertEqual(payload["action"], "servers-manager.inventory.associate")
        self.assertEqual(payload["targets"]["source"]["account_id"], "acct_a")
        self.assertEqual(payload["targets"]["destination"]["account_id"], "acct_b")
        self.assertEqual(self.store.list_databases(), before)
        self.assertEqual(self.app.get_command_receipt(self.command_id).status, "pending")

    def test_same_command_and_binding_replays_pending_receipt(self):
        self.execute()
        replay = self.execute()
        commands, outbox = self._rows()
        self.assertEqual(replay.status, "pending")
        self.assertTrue(replay.replayed)
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)

    def test_concurrent_same_command_commits_one_receipt_and_outbox(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            receipts = list(pool.map(lambda _index: self.execute(), range(2)))
        self.assertEqual({receipt.status for receipt in receipts}, {"pending"})
        self.assertEqual(sum(not receipt.replayed for receipt in receipts), 1)
        commands, outbox = self._rows()
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)

    def test_digest_or_target_conflict_does_not_replace_original_intent(self):
        self.execute()
        changed_target = AuthorizedActionTargets(
            source=targets_a_to_b().source,
            destination=Target("destination", "account", "account", "acct_c", "acct_c",
                               "svc_hosting_c", None, "service-rev-1", None, 0),
        )
        receipt = self.execute(targets=changed_target)
        self.assertEqual(receipt.status, "conflict")
        self.assertEqual(receipt.reason_code, "account_edge_command_conflict")
        self.assertEqual(self.execute(digest="b" * 64).status, "conflict")
        commands, outbox = self._rows()
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)
        self.assertEqual(json.loads(outbox[0][1])["targets"]["destination"]["account_id"], "acct_b")

    def test_uncertain_state_survives_restart_and_is_never_retried_automatically(self):
        self.execute()
        uncertain = self.store.mark_account_edge_command_uncertain(
            command_id=self.command_id, binding_digest=self.digest)
        self.assertEqual(uncertain.status, "uncertain")
        self.store = InventoryStore(self.path)
        self.app.store = self.store
        self.assertEqual(self.app.get_command_receipt(self.command_id).status, "uncertain")
        replay = self.execute()
        self.assertEqual(replay.status, "uncertain")
        commands, outbox = self._rows()
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)
        self.assertEqual(commands[0][3], "uncertain")
        self.assertEqual(outbox[0][2], "uncertain")

    def test_crash_after_local_commit_reopens_same_receipt(self):
        original = self.execute()
        recovered = InventoryStore(self.path).get_account_edge_command_receipt(self.command_id)
        self.assertEqual(original.status, "pending")
        self.assertEqual(recovered.status, "pending")
        self.assertTrue(recovered.replayed)

    def test_outbox_failure_rolls_back_receipt(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("CREATE TRIGGER reject_edge_outbox BEFORE INSERT ON "
                       "resource_account_edge_outbox BEGIN SELECT RAISE(ABORT,'synthetic'); END")
            db.commit()
        finally:
            db.close()
        with self.assertRaises(sqlite3.IntegrityError):
            self.execute()
        commands, outbox = self._rows()
        self.assertEqual(commands, [])
        self.assertEqual(outbox, [])

    def test_mutable_or_inconsistent_targets_fail_closed(self):
        class Mutable:
            source = targets_a_to_b().source
            destination = targets_a_to_b().destination

        with self.assertRaisesRegex(InventoryValidationError, "authorized_targets_invalid"):
            self.execute(targets=Mutable())
        invalid = AuthorizedActionTargets(
            source=targets_a_to_b().source,
            destination=Target("destination", "resource", "hosting", "res_synthetic_b",
                               "acct_b", "svc_hosting_b", 1, "rev", None, 0),
        )
        with self.assertRaisesRegex(InventoryValidationError, "authorized_targets_invalid"):
            self.execute(targets=invalid)

    def test_only_association_action_is_accepted(self):
        with self.assertRaisesRegex(InventoryValidationError, "account_edge_action_invalid"):
            self.app.execute_account_edge_command(
                command_id=self.command_id, binding_digest=self.digest,
                targets=targets_a_to_b(), action="servers-manager.inventory.delete")
        self.assertEqual(self._rows(), ([], []))


if __name__ == "__main__":
    unittest.main()
