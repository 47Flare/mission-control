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
from servers_manager.assistant_action_mutations import (
    build_mutation_action_handlers, mutation_action_declarations,
)
from servers_manager.assistant_actions import InventoryActionDenied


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


@dataclass(frozen=True)
class CoreEdgeReceipt:
    command_id: str
    binding_digest: str
    status: str
    resource_id: str
    edge_id: str
    edge_revision: int
    replayed: bool
    reason_code: str
    action_id: str
    action_version: str
    policy_revision: str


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
            action_id="servers-manager.hosting.associate_account",
            action_version="1.0.0",
        )

    def _rows(self):
        db = sqlite3.connect(self.path)
        try:
            command = db.execute(
                "SELECT command_id,binding_digest,payload_hash,action_id,action_version,command_kind,status,reason_code "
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
        self.assertEqual(receipt, {"status": "pending", "binding_digest": self.digest})
        self.assertNotIn(self.command_id, json.dumps(receipt))
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)
        self.assertEqual(commands[0][0], self.command_id)
        self.assertEqual(commands[0][3:7], (
            "servers-manager.hosting.associate_account", "1.0.0",
            "resource_account_edge.attach", "pending"))
        self.assertEqual(outbox[0][0], self.command_id)
        self.assertEqual(outbox[0][2], "pending")
        payload = json.loads(outbox[0][1])
        self.assertEqual(payload["action_id"], "servers-manager.hosting.associate_account")
        self.assertEqual(payload["action_version"], "1.0.0")
        self.assertEqual(payload["command_kind"], "resource_account_edge.attach")
        self.assertEqual(payload["targets"]["source"]["account_id"], "acct_a")
        self.assertEqual(payload["targets"]["destination"]["account_id"], "acct_b")
        self.assertEqual(self.store.list_databases(), before)
        self.assertEqual(self.app.get_command_receipt(
            self.command_id, self.digest,
            "servers-manager.hosting.associate_account", "1.0.0"), receipt)
        self.assertIsNone(self.app.get_command_receipt(
            "cmd_absent_000000000001", self.digest,
            "servers-manager.hosting.associate_account", "1.0.0"))
        self.assertEqual(
            self.app.get_command_receipt(
                self.command_id, "b" * 64,
                "servers-manager.hosting.associate_account", "1.0.0"),
            {"status": "conflict", "binding_digest": "b" * 64})
        self.assertEqual(
            self.app.get_command_receipt(
                self.command_id, self.digest,
                "servers-manager.site.associate_account", "1.0.0"),
            {"status": "conflict", "binding_digest": self.digest})

    def test_same_command_and_binding_replays_pending_receipt(self):
        self.execute()
        replay = self.execute()
        commands, outbox = self._rows()
        self.assertEqual(replay, {"status": "pending", "binding_digest": self.digest})
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)

    def test_concurrent_same_command_commits_one_receipt_and_outbox(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            receipts = list(pool.map(lambda _index: self.execute(), range(2)))
        self.assertEqual(receipts, [
            {"status": "pending", "binding_digest": self.digest},
            {"status": "pending", "binding_digest": self.digest},
        ])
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
        self.assertEqual(receipt, {"status": "conflict", "binding_digest": self.digest})
        self.assertEqual(self.execute(digest="b" * 64),
                         {"status": "conflict", "binding_digest": "b" * 64})
        commands, outbox = self._rows()
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)
        self.assertEqual(json.loads(outbox[0][1])["targets"]["destination"]["account_id"], "acct_b")

    def test_uncertain_state_survives_restart_and_is_never_retried_automatically(self):
        self.execute()
        uncertain = self.app.mark_account_edge_command_uncertain(
            command_id=self.command_id, binding_digest=self.digest,
            action_id="servers-manager.hosting.associate_account", action_version="1.0.0")
        self.assertEqual(uncertain, {"status": "uncertain", "binding_digest": self.digest})
        self.store = InventoryStore(self.path)
        self.app.store = self.store
        self.assertEqual(self.app.get_command_receipt(
            self.command_id, self.digest,
            "servers-manager.hosting.associate_account", "1.0.0"), uncertain)
        replay = self.execute()
        self.assertEqual(replay, uncertain)
        commands, outbox = self._rows()
        self.assertEqual(len(commands), 1)
        self.assertEqual(len(outbox), 1)
        self.assertEqual(commands[0][6], "uncertain")
        self.assertEqual(outbox[0][2], "uncertain")

    def test_crash_after_local_commit_reopens_same_receipt(self):
        original = self.execute()
        recovered = InventoryStore(self.path).get_account_edge_command_receipt(
            self.command_id, self.digest, "servers-manager.hosting.associate_account", "1.0.0")
        self.assertEqual(original, {"status": "pending", "binding_digest": self.digest})
        self.assertEqual(recovered, original)

    def test_previous_local_candidate_schema_with_rows_is_rejected_as_ambiguous(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("DROP TABLE resource_account_edge_outbox")
            db.execute("DROP TABLE resource_account_edge_commands")
            db.executescript("""
                CREATE TABLE resource_account_edge_commands (
                  command_id TEXT PRIMARY KEY, binding_digest TEXT NOT NULL,
                  payload_hash TEXT NOT NULL,
                  status TEXT NOT NULL CHECK(status IN ('pending','uncertain','completed')),
                  reason_code TEXT NOT NULL, resource_id TEXT, edge_id TEXT,
                  edge_revision INTEGER, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE resource_account_edge_outbox (
                  command_id TEXT PRIMARY KEY REFERENCES resource_account_edge_commands(command_id),
                  payload_json TEXT NOT NULL CHECK(length(payload_json)<=16384),
                  status TEXT NOT NULL CHECK(status IN ('pending','uncertain','completed')),
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
            """)
            now = "2026-12-02T00:00:00+00:00"
            db.execute("INSERT INTO resource_account_edge_commands "
                       "(command_id,binding_digest,payload_hash,status,reason_code,created_at,updated_at) "
                       "VALUES(?,?,?,'pending','core_receipt_reconciliation_required',?,?)",
                       (self.command_id, self.digest, "c" * 64, now, now))
            db.execute("INSERT INTO resource_account_edge_outbox "
                       "VALUES(?, '{}', 'pending', ?, ?)", (self.command_id, now, now))
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(RuntimeError, "servers_manager_edge_command_migration_ambiguous"):
            InventoryStore(self.path)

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
                targets=targets_a_to_b(), action_id="servers-manager.inventory.associate",
                action_version="1.0.0")
        with self.assertRaisesRegex(InventoryValidationError, "account_edge_action_invalid"):
            self.app.execute_account_edge_command(
                command_id=self.command_id, binding_digest=self.digest,
                targets=targets_a_to_b(), action_id="servers-manager.hosting.associate_account",
                action_version="2.0.0")
        with self.assertRaisesRegex(InventoryValidationError, "authorized_targets_invalid"):
            self.app.execute_account_edge_command(
                command_id=self.command_id, binding_digest=self.digest,
                targets=targets_a_to_b(), action_id="servers-manager.site.associate_account",
                action_version="1.0.0")
        self.assertEqual(self._rows(), ([], []))

    def test_account_association_declarations_are_resource_scoped_attach_only(self):
        declarations = {item["id"]: item for item in mutation_action_declarations()}
        for kind in ("server", "virtual_machine", "container", "hosting", "site",
                     "directory", "database_service", "database"):
            action = declarations[f"{kind}.associate_account"]
            self.assertEqual(action["scope"], "resource")
            self.assertEqual(action["resource_type"], kind)
            self.assertEqual(action["effect"], "write")
            self.assertEqual(action["operation"], "admin")
            self.assertEqual(action["oauth_scope"], "mcp:admin")
            self.assertTrue(action["confirmation_required"])
            self.assertEqual(set(action["parameters"]["properties"]),
                             {"resource_ref", "associated"})
            reference = action["parameters"]["properties"]["resource_ref"]
            self.assertEqual(reference["format"], "resource_ref")
            self.assertEqual(reference["resource_type"], kind)
            self.assertEqual(action["parameters"]["properties"]["associated"]["type"],
                             "boolean")
            self.assertEqual(action["parameters"]["properties"]["associated"]["enum"],
                             [True])

    def test_association_uses_core_host_capability_without_local_inventory_write(self):
        command_id = "synthetic-edge-command-000000000001"
        action_id = "servers-manager.hosting.associate_account"
        resource_ref = "registry-hosting-synthetic-a"
        identity = SimpleNamespace(authenticated=True, role="superadmin",
                                   subject_id="synthetic-superadmin")
        client = SimpleNamespace(access_account_id="acct_b")
        calls = []
        receipt = CoreEdgeReceipt(command_id, self.digest, "completed", resource_ref,
            "edge_0123456789abcdef0123456789abcdef", 1, False, "attached", action_id,
            "1.0.0", "policy-synthetic-v1")
        replay_receipt = CoreEdgeReceipt(command_id, self.digest, "completed", resource_ref,
            "edge_0123456789abcdef0123456789abcdef", 1, True, "attached", action_id,
            "1.0.0", "policy-synthetic-v1")
        receipts = iter((receipt, replay_receipt))

        class EdgeCommand:
            def apply(self, *args, **kwargs):
                calls.append((args, kwargs))
                return next(receipts)

        action_context = SimpleNamespace(
            plugin_id="servers-manager", action_id=action_id,
            capability="servers-manager:inventory.associate", identity=identity,
            client=client, service_key="servers-manager.inventory",
            service_id="service-association-synthetic",
            authorize_permission=lambda permission, service_id: (
                permission == "servers-manager:inventory.associate"
                and service_id == "service-association-synthetic"),
            resource_account_edge_command=EdgeCommand())
        app = InventoryApplication(store=self.store, resources=None,
            account_directory=None, account_resolver=None, audit_sink=None,
            action_context_provider=lambda: action_context)
        handlers = build_mutation_action_handlers(SimpleNamespace(
            _store=self.store, _application=app))
        result = handlers["hosting.associate_account"](
            parameters={"resource_ref": resource_ref, "associated": True},
            principal=SimpleNamespace(identity=identity), client=client,
            resource_id=resource_ref,
            idempotency_key="synthetic-edge-idempotency-0001",
            command_id=command_id, binding_digest=self.digest,
            authorized_targets=targets_a_to_b())
        replay = handlers["hosting.associate_account"](
            parameters={"resource_ref": resource_ref, "associated": True},
            principal=SimpleNamespace(identity=identity), client=client,
            resource_id=resource_ref,
            idempotency_key="synthetic-edge-idempotency-0001",
            command_id=command_id, binding_digest=self.digest,
            authorized_targets=targets_a_to_b())

        self.assertEqual(calls, [((), {}), ((), {})])
        self.assertEqual(result, {
            "resource_id": resource_ref,
            "edge_id": "edge_0123456789abcdef0123456789abcdef",
            "edge_revision": 1, "reason_code": "attached",
        })
        self.assertEqual(replay, result)
        self.assertEqual(self._rows(), ([], []))

    def test_site_and_database_associations_use_the_same_host_capability(self):
        identity = SimpleNamespace(authenticated=True, role="superadmin",
                                   subject_id="synthetic-superadmin")
        client = SimpleNamespace(access_account_id="acct_b")
        calls = []
        action_context = SimpleNamespace(
            plugin_id="servers-manager", action_id=None,
            capability="servers-manager:inventory.associate", identity=identity,
            client=client, service_key="servers-manager.inventory",
            service_id="service-association-synthetic",
            authorize_permission=lambda *_: True,
            resource_account_edge_command=None)
        app = InventoryApplication(store=self.store, resources=None,
            account_directory=None, account_resolver=None, audit_sink=None,
            action_context_provider=lambda: action_context)
        handlers = build_mutation_action_handlers(SimpleNamespace(
            _store=self.store, _application=app))

        for index, kind in enumerate(("site", "database"), start=1):
            action_id = f"servers-manager.{kind}.associate_account"
            command_id = f"synthetic-edge-command-{index:016d}"
            resource_ref = f"registry-{kind}-synthetic-a"
            receipt = CoreEdgeReceipt(command_id, self.digest, "completed", resource_ref,
                f"edge_{index:032x}", 1, False, "attached", action_id,
                "1.0.0", "policy-synthetic-v1")

            class EdgeCommand:
                def apply(self, *args, **kwargs):
                    calls.append((action_id.split(".")[1], args, kwargs))
                    return receipt

            action_context.action_id = action_id
            action_context.resource_account_edge_command = EdgeCommand()
            result = handlers[f"{kind}.associate_account"](
                parameters={"resource_ref": resource_ref, "associated": True},
                principal=SimpleNamespace(identity=identity), client=client,
                resource_id=resource_ref,
                idempotency_key=f"synthetic-edge-idempotency-{index:04d}",
                command_id=command_id, binding_digest=self.digest,
                authorized_targets=targets_a_to_b())
            self.assertEqual(result["resource_id"], resource_ref)
            self.assertEqual(result["edge_id"], f"edge_{index:032x}")

        self.assertEqual(calls, [("site", (), {}), ("database", (), {})])
        self.assertEqual(self._rows(), ([], []))

    def test_detach_input_and_missing_host_capability_fail_closed(self):
        command_id = "synthetic-edge-command-000000000002"
        action_id = "servers-manager.site.associate_account"
        resource_ref = "registry-site-synthetic-a"
        identity = SimpleNamespace(authenticated=True, role="superadmin",
                                   subject_id="synthetic-superadmin")
        client = SimpleNamespace(access_account_id="acct_b")
        calls = []

        class EdgeCommand:
            def apply(self, *args, **kwargs):
                calls.append((args, kwargs))
                return CoreEdgeReceipt(command_id, self_outer.digest, "completed",
                    resource_ref, "edge_0123456789abcdef0123456789abcdef", 1, False,
                    "attached", action_id, "1.0.0", "policy-synthetic-v1")

        self_outer = self
        action_context = SimpleNamespace(
            plugin_id="servers-manager", action_id=action_id,
            capability="servers-manager:inventory.associate", identity=identity,
            client=client, service_key="servers-manager.inventory",
            service_id="service-association-synthetic",
            authorize_permission=lambda *_: True,
            resource_account_edge_command=EdgeCommand())
        app = InventoryApplication(store=self.store, resources=None,
            account_directory=None, account_resolver=None, audit_sink=None,
            action_context_provider=lambda: action_context)
        handler = build_mutation_action_handlers(SimpleNamespace(
            _store=self.store, _application=app))["site.associate_account"]
        call = dict(principal=SimpleNamespace(identity=identity), client=client,
            resource_id=resource_ref,
            idempotency_key="synthetic-edge-idempotency-0002",
            command_id=command_id, binding_digest=self.digest,
            authorized_targets=targets_a_to_b())
        with self.assertRaisesRegex(InventoryActionDenied,
                                    "authorized_resource_edge_context_required"):
            handler(parameters={"resource_ref": resource_ref, "associated": False}, **call)
        self.assertEqual(calls, [])

        action_context.resource_account_edge_command = None
        with self.assertRaisesRegex(InventoryActionDenied,
                                    "resource_account_edge_command_unavailable"):
            handler(parameters={"resource_ref": resource_ref, "associated": True}, **call)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
