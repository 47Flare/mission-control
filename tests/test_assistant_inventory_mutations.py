import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from servers_manager.assistant_action_mutations import build_mutation_action_handlers
from servers_manager.assistant_actions import InventoryActionDenied
from servers_manager.store import ActionIdempotencyConflict, InventoryStore


def server_form(name="Synthetic A"):
    return {
        "name": name, "description": "synthetic", "server_type": "physical",
        "status": "active", "environment": "development", "hostname": "private.invalid",
        "ip_address": "192.0.2.19", "management_port": "22",
        "management_protocol": "ssh", "operating_system": "Linux",
        "ssh_fingerprint": "SHA256:synthetic", "ownership": "internal",
    }


def invoke(handlers, action, account, params, key):
    return handlers[action](parameters=params,
        principal=SimpleNamespace(identity=SimpleNamespace(subject_id="synthetic-admin")),
        client=SimpleNamespace(access_account_id=account), resource_id=None,
        idempotency_key=key)


class AssistantInventoryMutationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "inventory.sqlite3"
        self.store = InventoryStore(str(self.path))
        self.handlers = build_mutation_action_handlers(SimpleNamespace(_store=self.store))

    def registry_ref(self, kind, local_id, account, ref):
        table, id_column, ref_column, resource_kind = self.store._registry_ref_table(kind)
        db = sqlite3.connect(self.path)
        try:
            if resource_kind is None:
                db.execute(f"INSERT INTO {table}({id_column},account_id,{ref_column},revision) "
                           "VALUES(?,?,?,1)", (local_id, account, ref))
            else:
                db.execute(f"INSERT INTO {table}(resource_kind,{id_column},account_id,{ref_column},revision) "
                           "VALUES(?,?,?, ?,1)", (resource_kind, local_id, account, ref))
            db.commit()
        finally:
            db.close()

    def test_create_update_archive_retry_conflict_and_registry_outbox(self):
        create = {"fields": {"name": "Synthetic A", "server_type": "physical",
                             "status": "active", "environment": "development"}}
        result = invoke(self.handlers, "server.create", "acct_a", create,
                        "synthetic-server-create-0001")
        self.assertFalse(result["replayed"])
        local_id = result["resource"]["local_id"]
        self.assertEqual(result["resource"]["local_outbox_state"], "pending")
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM servers").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT desired_status FROM registry_outbox WHERE server_id=?",
                                        (local_id,)).fetchone()[0], "active")
        finally:
            db.close()

        replay = invoke(self.handlers, "server.create", "acct_a", create,
                        "synthetic-server-create-0001")
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["resource"]["local_id"], local_id)
        with self.assertRaises(ActionIdempotencyConflict):
            invoke(self.handlers, "server.create", "acct_a",
                   {"fields": {"name": "Different", "server_type": "physical",
                                "status": "active", "environment": "development"}},
                   "synthetic-server-create-0001")

        self.registry_ref("server", local_id, "acct_a", "registry-server-a")
        changed = invoke(self.handlers, "server.update", "acct_a", {
            "resource_ref": "registry-server-a", "fields": {"name": "Renamed Synthetic A"},
        }, "synthetic-server-update-0001")
        self.assertEqual(changed["resource"]["name"], "Renamed Synthetic A")
        self.assertEqual(changed["resource"]["registry_resource_id"], "registry-server-a")

        archived = invoke(self.handlers, "server.archive", "acct_a",
                          {"resource_ref": "registry-server-a"},
                          "synthetic-server-archive-0001")
        self.assertEqual(archived["resource"]["status"], "archived")
        self.assertEqual(archived["resource"]["local_outbox_state"], "pending")
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("SELECT desired_status FROM registry_outbox WHERE server_id=?",
                                        (local_id,)).fetchone()[0], "revoked")
        finally:
            db.close()

    def test_account_association_preserves_other_account_and_is_scoped(self):
        row = self.store.create(server_form(), "acct_a")
        self.registry_ref("server", row["id"], "acct_a", "registry-shared-server")
        result = invoke(self.handlers, "server.associate_account", "acct_b", {
            "resource_ref": "registry-shared-server", "associated": True,
        }, "synthetic-associate-b-0001")
        self.assertEqual(result["resource"]["local_id"], row["id"])
        self.assertEqual(self.store.accounts(row["id"]), ["acct_a", "acct_b"])
        self.registry_ref("server", row["id"], "acct_b", "registry-shared-server-b")
        denied = invoke(self.handlers, "server.update", "acct_b", {
            "resource_ref": "registry-shared-server-b", "fields": {"name": "Changed by B"},
        }, "synthetic-update-b-0001")
        self.assertEqual(denied["resource"]["name"], "Changed by B")

        other = self.store.create(server_form("B only"), "acct_b")
        self.registry_ref("server", other["id"], "acct_b", "registry-server-b")
        with self.assertRaisesRegex(InventoryActionDenied, "resource_not_available"):
            invoke(self.handlers, "server.update", "acct_a", {
                "resource_ref": "registry-server-b", "fields": {"name": "leak"},
            }, "synthetic-update-a-0001")
        self.assertEqual(self.store.get(other["id"])["name"], "B only")

    def test_instance_create_uses_typed_host_reference_and_existing_store_validation(self):
        host = self.store.create(server_form(), "acct_a")
        self.registry_ref("server", host["id"], "acct_a", "registry-host-a")
        result = invoke(self.handlers, "virtual_machine.create", "acct_a", {
            "host_server_ref": "registry-host-a", "kind": "virtual_machine",
            "fields": {"name": "Synthetic VM", "status": "active",
                       "environment": "development"},
        }, "synthetic-vm-create-0001")
        self.assertEqual(result["resource"]["resource_type"], "virtual_machine")
        self.assertEqual(result["resource"]["name"], "Synthetic VM")
        self.assertEqual(result["resource"]["local_outbox_state"], "pending")

    def test_create_and_update_all_inventory_categories(self):
        server = self.store.create(server_form(), "acct_a")
        self.registry_ref("server", server["id"], "acct_a", "reg-srv")

        vm = invoke(self.handlers, "virtual_machine.create", "acct_a", {
            "host_server_ref": "reg-srv", "kind": "virtual_machine",
            "fields": {"name": "VM before", "status": "active", "environment": "development"},
        }, "synthetic-vm-matrix-0001")["resource"]
        self.registry_ref("virtual_machine", vm["local_id"], "acct_a", "reg-vm")
        container = invoke(self.handlers, "container.create", "acct_a", {
            "host_virtual_machine_ref": "reg-vm", "kind": "container",
            "fields": {"name": "Container before", "status": "active", "environment": "development"},
        }, "synthetic-container-create-0001")["resource"]
        self.registry_ref("container", container["local_id"], "acct_a", "reg-container")

        hosting = invoke(self.handlers, "hosting.create", "acct_a", {
            "host_server_ref": "reg-srv",
            "fields": {"name": "Hosting before", "hosting_type": "shared",
                       "status": "active", "environment": "development"},
        }, "synthetic-hosting-create-0001")["resource"]
        self.registry_ref("hosting", hosting["local_id"], "acct_a", "reg-hosting")
        site = invoke(self.handlers, "site.create", "acct_a", {
            "hosting_ref": "reg-hosting",
            "fields": {"name": "Site before", "status": "active", "environment": "development"},
        }, "synthetic-site-create-0001")["resource"]
        self.registry_ref("site", site["local_id"], "acct_a", "reg-site")

        directory = invoke(self.handlers, "directory.create", "acct_a", {
            "host_server_ref": "reg-srv", "hosting_ref": "reg-hosting",
            "site_refs": ["reg-site"], "document_root_refs": ["reg-site"],
            "fields": {"name": "Directory before", "directory_type": "document_root",
                       "path": "/synthetic/account-a", "path_style": "posix",
                       "status": "active", "environment": "development"},
        }, "synthetic-directory-create-0001")["resource"]
        self.registry_ref("directory", directory["local_id"], "acct_a", "reg-directory")
        service = invoke(self.handlers, "database_service.create", "acct_a", {
            "host_server_ref": "reg-srv",
            "fields": {"name": "DB service before", "engine": "mariadb",
                       "status": "active", "environment": "development", "ownership": "internal"},
        }, "synthetic-dbservice-create-0001")["resource"]
        self.registry_ref("database_service", service["local_id"], "acct_a", "reg-dbservice")
        database = invoke(self.handlers, "database.create", "acct_a", {
            "database_service_ref": "reg-dbservice", "site_refs": ["reg-site"],
            "fields": {"name": "Database before", "database_name": "synthetic_a",
                       "status": "active", "environment": "development"},
        }, "synthetic-database-create-0001")["resource"]
        self.registry_ref("database", database["local_id"], "acct_a", "reg-database")

        targets = [
            ("virtual_machine", "reg-vm", "VM after"),
            ("container", "reg-container", "Container after"),
            ("hosting", "reg-hosting", "Hosting after"),
            ("site", "reg-site", "Site after"),
            ("directory", "reg-directory", "Directory after"),
            ("database_service", "reg-dbservice", "DB service after"),
            ("database", "reg-database", "Database after"),
        ]
        for index, (kind, ref, name) in enumerate(targets):
            result = invoke(self.handlers, f"{kind}.update", "acct_a", {
                "resource_ref": ref, "fields": {"name": name},
            }, f"synthetic-update-matrix-{index:04d}")
            self.assertEqual(result["resource"]["name"], name)

        archived_directory = invoke(self.handlers, "directory.archive", "acct_a",
            {"resource_ref": "reg-directory"}, "synthetic-directory-archive-0001")
        self.assertEqual(archived_directory["resource"]["status"], "archived")
        archived_database = invoke(self.handlers, "database.archive", "acct_a",
            {"resource_ref": "reg-database"}, "synthetic-database-archive-0001")
        self.assertEqual(archived_database["resource"]["status"], "archived")
        self.assertEqual(archived_database["resource"]["local_outbox_state"], "pending")
        self.assertNotIn("path", json.dumps(directory))

    def test_create_and_update_all_inventory_categories(self):
        server = self.store.create(server_form(), "acct_a")
        self.registry_ref("server", server["id"], "acct_a", "reg-srv")

        vm = invoke(self.handlers, "virtual_machine.create", "acct_a", {
            "host_server_ref": "reg-srv", "kind": "virtual_machine",
            "fields": {"name": "VM before", "status": "active", "environment": "development"},
        }, "synthetic-vm-matrix-0001")["resource"]
        self.registry_ref("virtual_machine", vm["local_id"], "acct_a", "reg-vm")
        container = invoke(self.handlers, "container.create", "acct_a", {
            "host_virtual_machine_ref": "reg-vm", "kind": "container",
            "fields": {"name": "Container before", "status": "active", "environment": "development"},
        }, "synthetic-container-create-0001")["resource"]
        self.registry_ref("container", container["local_id"], "acct_a", "reg-container")

        hosting = invoke(self.handlers, "hosting.create", "acct_a", {
            "host_server_ref": "reg-srv",
            "fields": {"name": "Hosting before", "hosting_type": "shared",
                       "status": "active", "environment": "development"},
        }, "synthetic-hosting-create-0001")["resource"]
        self.registry_ref("hosting", hosting["local_id"], "acct_a", "reg-hosting")
        site = invoke(self.handlers, "site.create", "acct_a", {
            "hosting_ref": "reg-hosting",
            "fields": {"name": "Site before", "status": "active", "environment": "development"},
        }, "synthetic-site-create-0001")["resource"]
        self.registry_ref("site", site["local_id"], "acct_a", "reg-site")

        directory = invoke(self.handlers, "directory.create", "acct_a", {
            "host_server_ref": "reg-srv", "hosting_ref": "reg-hosting",
            "site_refs": ["reg-site"], "document_root_refs": ["reg-site"],
            "fields": {"name": "Directory before", "directory_type": "document_root",
                       "path": "/synthetic/account-a", "path_style": "posix",
                       "status": "active", "environment": "development"},
        }, "synthetic-directory-create-0001")["resource"]
        self.registry_ref("directory", directory["local_id"], "acct_a", "reg-directory")
        service = invoke(self.handlers, "database_service.create", "acct_a", {
            "host_server_ref": "reg-srv",
            "fields": {"name": "DB service before", "engine": "mariadb",
                       "status": "active", "environment": "development", "ownership": "internal"},
        }, "synthetic-dbservice-create-0001")["resource"]
        self.registry_ref("database_service", service["local_id"], "acct_a", "reg-dbservice")
        database = invoke(self.handlers, "database.create", "acct_a", {
            "database_service_ref": "reg-dbservice", "site_refs": ["reg-site"],
            "fields": {"name": "Database before", "database_name": "synthetic_a",
                       "status": "active", "environment": "development"},
        }, "synthetic-database-create-0001")["resource"]
        self.registry_ref("database", database["local_id"], "acct_a", "reg-database")

        targets = [
            ("virtual_machine", "reg-vm", "VM after"),
            ("container", "reg-container", "Container after"),
            ("hosting", "reg-hosting", "Hosting after"),
            ("site", "reg-site", "Site after"),
            ("directory", "reg-directory", "Directory after"),
            ("database_service", "reg-dbservice", "DB service after"),
            ("database", "reg-database", "Database after"),
        ]
        for index, (kind, ref, name) in enumerate(targets):
            result = invoke(self.handlers, f"{kind}.update", "acct_a", {
                "resource_ref": ref, "fields": {"name": name},
            }, f"synthetic-update-matrix-{index:04d}")
            self.assertEqual(result["resource"]["name"], name)

        archived_directory = invoke(self.handlers, "directory.archive", "acct_a",
            {"resource_ref": "reg-directory"}, "synthetic-directory-archive-0001")
        self.assertEqual(archived_directory["resource"]["status"], "archived")
        archived_database = invoke(self.handlers, "database.archive", "acct_a",
            {"resource_ref": "reg-database"}, "synthetic-database-archive-0001")
        self.assertEqual(archived_database["resource"]["status"], "archived")
        self.assertEqual(archived_database["resource"]["local_outbox_state"], "pending")
        self.assertNotIn("path", json.dumps(directory))

    def test_outbox_failure_rolls_back_create_and_receipt_then_retry_succeeds(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("CREATE TRIGGER reject_test_outbox BEFORE INSERT ON registry_outbox "
                       "BEGIN SELECT RAISE(ABORT,'synthetic_outbox_failure'); END")
            db.commit()
        finally:
            db.close()
        params = {"fields": {"name": "Atomic A", "server_type": "physical",
                             "status": "active", "environment": "development"}}
        with self.assertRaises(sqlite3.IntegrityError):
            invoke(self.handlers, "server.create", "acct_a", params,
                   "synthetic-outbox-create-0001")
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM servers").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM assistant_action_receipts").fetchone()[0], 0)
            db.execute("DROP TRIGGER reject_test_outbox")
            db.commit()
        finally:
            db.close()
        result = invoke(self.handlers, "server.create", "acct_a", params,
                        "synthetic-outbox-create-0001")
        self.assertFalse(result["replayed"])
        self.assertEqual(result["resource"]["name"], "Atomic A")


if __name__ == "__main__":
    unittest.main()
