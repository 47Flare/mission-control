import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

from servers_manager.assistant_actions import (
    InventoryActionDenied, action_declarations, build_read_action_handlers,
)
from servers_manager import create_plugin
from servers_manager.store import InventoryStore, InventoryValidationError
from servers_manager.application import InventoryApplication
from servers_manager.assistant_action_mutations import build_mutation_action_handlers
from servers_manager.assistant_action_mutations import mutation_action_declarations


def server_form(name):
    return {
        "name": name, "description": "synthetic", "server_type": "physical",
        "status": "active", "environment": "development", "hostname": "private.invalid",
        "ip_address": "192.0.2.9", "management_port": "22",
        "management_protocol": "ssh", "operating_system": "Linux",
        "ssh_fingerprint": "SHA256:synthetic-only", "ownership": "internal",
    }


def invoke(handlers, action, account_id, parameters):
    return handlers[action](parameters=parameters,
        principal=SimpleNamespace(identity=SimpleNamespace(role="superadmin")),
        client=SimpleNamespace(access_account_id=account_id), resource_id=None,
        idempotency_key="synthetic-read-key-0001")


class AssistantInventoryActionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = InventoryStore(str(Path(self.temp.name) / "inventory.sqlite3"))
        self.plugin = SimpleNamespace(_store=self.store)
        self.handlers = build_read_action_handlers(self.plugin)
        self.shared_server = self.store.create(
            server_form("Synthetic Shared Host"), "acct_a\nacct_b")
        self.hosting_a = self.store.create_hosting({
            "name": "Synthetic Hosting A", "hosting_type": "shared",
            "status": "active", "environment": "development",
        }, "server", self.shared_server["id"], "acct_a")
        self.hosting_b = self.store.create_hosting({
            "name": "Synthetic Hosting B", "hosting_type": "shared",
            "status": "active", "environment": "development",
        }, "server", self.shared_server["id"], "acct_b")
        self.site_a = self.store.create_site({
            "name": "Synthetic Site A", "status": "active", "environment": "development",
        }, self.hosting_a["id"], "acct_a")
        self.site_b = self.store.create_site({
            "name": "Synthetic Site B", "status": "active", "environment": "development",
        }, self.hosting_b["id"], "acct_b")
        self.directory_a = self.store.create_directory({
            "name": "Synthetic Root A", "directory_type": "document_root",
            "path": "/private/synthetic/a", "path_style": "posix",
            "status": "active", "environment": "development",
        }, "server", self.shared_server["id"], self.hosting_a["id"], "acct_a",
            [self.site_a["id"]], [self.site_a["id"]])
        self.vm_a = self.store.create_instance({
            "name": "Synthetic VM A", "status": "active", "environment": "development",
        }, "virtual_machine", "server", self.shared_server["id"], "acct_a")
        self.container_b = self.store.create_instance({
            "name": "Synthetic Container B", "status": "active", "environment": "development",
        }, "container", "server", self.shared_server["id"], "acct_b")
        self.database_service_a = self.store.create_database_service({
            "name": "Synthetic SQL A", "engine": "mariadb", "status": "active",
            "environment": "development", "ownership": "client",
        }, "server", self.shared_server["id"], "acct_a")
        self.database_service_b = self.store.create_database_service({
            "name": "Synthetic SQL B", "engine": "mariadb", "status": "active",
            "environment": "development", "ownership": "client",
        }, "server", self.shared_server["id"], "acct_b")
        self.database_a = self.store.create_database({
            "name": "Synthetic DB A", "database_name": "synthetic_a",
            "status": "active", "environment": "development",
        }, self.database_service_a["id"], "acct_a", [self.site_a["id"]])
        self.database_b = self.store.create_database({
            "name": "Synthetic DB B", "database_name": "synthetic_b",
            "status": "active", "environment": "development",
        }, self.database_service_b["id"], "acct_b", [self.site_b["id"]])

    def test_candidate_read_declarations_are_not_enabled_in_manifest(self):
        manifest_path = Path(__file__).parents[1] / "servers_manager" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual({item["id"] for item in manifest["assistant_actions"]}, {
            "hosting.associate_account", "site.associate_account",
            "database.associate_account"})
        self.assertEqual(manifest["permissions"], ["servers-manager:inventory.associate"])
        self.assertEqual(set(self.handlers), {item["id"] for item in action_declarations()})
        for action in action_declarations():
            self.assertEqual(action["scope"], "account")
            self.assertEqual(action["effect"], "read")
            self.assertEqual(action["operation"], "read")
            self.assertEqual(action["oauth_scope"], "mcp:read")
            self.assertFalse(action["confirmation_required"])
            self.assertEqual(action["service"], "servers-manager.inventory")

    def test_plugin_does_not_register_unapproved_candidate_actions(self):
        class Context:
            def __init__(self, path):
                self.settings = {"servers-manager.database_path": path}
                self.resources = object()
                self.services = SimpleNamespace(plugin_ports={}, audit=object())
                self.actions = {}
                self.permissions = []

            def add_blueprint(self, blueprint, *, policies):
                self.blueprint = blueprint
                self.policies = policies

            def add_menu_item(self, item):
                self.menu = item

            def add_permission(self, permission):
                self.permissions.append(permission)

            def register_assistant_action(self, action_id, handler):
                self.actions[action_id] = handler
                return True

        context = Context(str(Path(self.temp.name) / "registration.sqlite3"))
        plugin = create_plugin()
        plugin.register(context)
        self.assertEqual(context.actions, {})
        self.assertEqual(context.permissions, [])

    def test_association_candidates_are_host_backed_without_host_allowlist(self):
        handlers = build_mutation_action_handlers(SimpleNamespace(
            _store=self.store, _application=object()))
        association_handlers = {f"{kind}.associate_account" for kind in (
            "hosting", "site", "database")}
        self.assertEqual(set(handlers), {
            "server.create", "database_service.create", *association_handlers})
        manifest_path = Path(__file__).parents[1] / "servers_manager" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        declared = {item["id"]: item for item in manifest["assistant_actions"]}
        for action in mutation_action_declarations():
            if action["id"].endswith(".associate_account"):
                self.assertEqual(declared[action["id"]], action)
        self.assertIn("servers-manager:inventory.associate", manifest["permissions"])

    def test_action_context_rejects_association_target_outside_selected_account(self):
        client = SimpleNamespace(access_account_id="acct_a")
        action_context = SimpleNamespace(client=client)
        app = InventoryApplication(
            store=self.store, resources=None, account_directory=None,
            account_resolver=lambda account_id: client if account_id == "acct_a" else None,
            audit_sink=None, action_context_provider=lambda: action_context)
        with self.assertRaisesRegex(InventoryValidationError, "action_account_context_mismatch"):
            app.validate_accounts("acct_b", action_context=action_context)

    def test_summary_search_and_relationships_are_account_scoped(self):
        summary_a = invoke(self.handlers, "inventory.summary", "acct_a", {})
        summary_b = invoke(self.handlers, "inventory.summary", "acct_b", {})
        counts_a = {row["resource_type"]: row["count"] for row in summary_a["counts"]}
        counts_b = {row["resource_type"]: row["count"] for row in summary_b["counts"]}
        self.assertEqual(counts_a["hosting"], 1)
        self.assertEqual(counts_b["hosting"], 1)
        self.assertEqual(counts_a["site"], 1)
        self.assertEqual(counts_b["site"], 1)

        search_a = invoke(self.handlers, "inventory.search", "acct_a", {"query": "synthetic"})
        search_b = invoke(self.handlers, "inventory.search", "acct_b", {"query": "synthetic"})
        names_a = {item["name"] for item in search_a["items"]}
        names_b = {item["name"] for item in search_b["items"]}
        self.assertIn("Synthetic Site A", names_a)
        self.assertNotIn("Synthetic Site B", names_a)
        self.assertIn("Synthetic Site B", names_b)
        self.assertNotIn("Synthetic Site A", names_b)

        related_a = invoke(self.handlers, "resource.relationships", "acct_a", {
            "resource_type": "server", "local_id": self.shared_server["id"],
        })
        child_names = {item["name"] for item in related_a["children"]}
        self.assertIn("Synthetic Hosting A", child_names)
        self.assertNotIn("Synthetic Hosting B", child_names)

    def test_explicit_server_hosting_and_site_lists_are_account_scoped(self):
        self.store.create({**server_form("Synthetic B host")}, "acct_b")
        servers_a = invoke(self.handlers, "server.list", "acct_a", {})
        servers_b = invoke(self.handlers, "server.list", "acct_b", {})
        self.assertEqual({row["name"] for row in servers_a["items"]}, {"Synthetic Shared Host"})
        self.assertEqual({row["name"] for row in servers_b["items"]},
                         {"Synthetic Shared Host", "Synthetic B host"})
        limited_b = invoke(self.handlers, "server.list", "acct_b", {"limit": 1})
        self.assertEqual(limited_b["count"], 1)
        self.assertTrue(limited_b["truncated"])
        for action, own_name, foreign_name in (
                ("hosting.list", "Synthetic Hosting A", "Synthetic Hosting B"),
                ("site.list", "Synthetic Site A", "Synthetic Site B")):
            result_a = invoke(self.handlers, action, "acct_a", {})
            result_b = invoke(self.handlers, action, "acct_b", {})
            self.assertEqual({row["name"] for row in result_a["items"]}, {own_name})
            self.assertEqual({row["name"] for row in result_b["items"]}, {foreign_name})
            self.assertFalse(result_a["truncated"])

    def test_resource_from_other_account_is_indistinguishable_from_missing(self):
        with self.assertRaisesRegex(InventoryActionDenied, "resource_not_available"):
            invoke(self.handlers, "resource.get", "acct_a", {
                "resource_type": "site", "local_id": self.site_b["id"],
            })

    def test_account_inventory_uses_account_scoped_store_queries_only(self):
        client = SimpleNamespace(access_account_id="acct_a")
        action_context = SimpleNamespace(client=client)
        app = InventoryApplication(
            store=self.store, resources=None, account_directory=None,
            account_resolver=lambda account_id: client if account_id == "acct_a" else None,
            audit_sink=None, action_context_provider=lambda: action_context)
        global_methods = (
            "list_servers", "list_instances", "list_hostings", "list_sites",
            "list_directories", "list_database_services", "list_databases",
        )
        with patch.multiple(self.store, **{
                name: (lambda *args, **kwargs: self.fail(f"global enumeration: {name}"))
                for name in global_methods}):
            inventory = app.inventory_for_account("acct_a", action_context=action_context)
        self.assertEqual([row["id"] for row in inventory["server"]], [self.shared_server["id"]])
        self.assertEqual([row["id"] for row in inventory["hosting"]], [self.hosting_a["id"]])
        self.assertEqual([row["id"] for row in inventory["site"]], [self.site_a["id"]])
        self.assertEqual([row["id"] for row in inventory["directory"]], [self.directory_a["id"]])
        self.assertEqual([row["id"] for row in inventory["virtual_machine"]], [self.vm_a["id"]])
        self.assertEqual(inventory["container"], [])
        self.assertEqual([row["id"] for row in inventory["database_service"]], [self.database_service_a["id"]])
        self.assertEqual([row["id"] for row in inventory["database"]], [self.database_a["id"]])
        self.assertEqual(inventory["server"][0]["accounts"], ["acct_a"])

    def test_projection_omits_private_path_network_and_ssh_metadata(self):
        result = invoke(self.handlers, "resource.get", "acct_a", {
            "resource_type": "directory", "local_id": self.directory_a["id"],
        })["resource"]
        encoded = json.dumps(result)
        self.assertNotIn("/private/synthetic/a", encoded)
        self.assertNotIn("192.0.2.9", encoded)
        self.assertNotIn("private.invalid", encoded)
        self.assertNotIn("SHA256:synthetic-only", encoded)
        self.assertEqual(result["local_id"], self.directory_a["id"])
        self.assertEqual(result["local_outbox_state"], "pending")

    def test_missing_account_context_fails_closed(self):
        with self.assertRaisesRegex(InventoryActionDenied, "account_context_required"):
            self.handlers["inventory.summary"](
                parameters={}, principal=None, client=None, resource_id=None,
                idempotency_key="synthetic-read-key-0001")


if __name__ == "__main__":
    unittest.main()
