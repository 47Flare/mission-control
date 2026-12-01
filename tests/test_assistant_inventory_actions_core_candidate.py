"""Cross-contract smoke test; run with ATLAS_ASSISTANT_ACTIONS_CORE set."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from servers_manager.assistant_actions import action_declarations, build_read_action_handlers
from servers_manager.assistant_action_mutations import mutation_action_declarations
from servers_manager.store import InventoryStore


class CoreCandidateReadActionTests(unittest.TestCase):
    def setUp(self):
        core_path = os.environ.get("ATLAS_ASSISTANT_ACTIONS_CORE")
        if not core_path:
            self.skipTest("set ATLAS_ASSISTANT_ACTIONS_CORE for the Core candidate contract run")
        sys.path.insert(0, core_path)
        from core.assistant_actions import AssistantActionBroker
        from core.contracts import AuthorizationDecision, ClientContext, Identity
        from core.plugin_registry import manifest_from_mapping

        self.AssistantActionBroker = AssistantActionBroker
        from core.assistant_actions import ActionDenied
        self.ActionDenied = ActionDenied
        self.ClientContext = ClientContext
        self.Identity = Identity
        self.AuthorizationDecision = AuthorizationDecision
        self.manifest_from_mapping = manifest_from_mapping
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = InventoryStore(str(Path(self.temp.name) / "inventory.sqlite3"))
        self.store.create({
            "name": "Synthetic A only", "description": "", "server_type": "physical",
            "status": "active", "environment": "development", "hostname": "",
            "ip_address": "", "management_port": "", "management_protocol": "",
            "operating_system": "", "ssh_fingerprint": "", "ownership": "unspecified",
        }, "acct_a")
        self.store.create({
            "name": "Synthetic B only", "description": "", "server_type": "physical",
            "status": "active", "environment": "development", "hostname": "",
            "ip_address": "", "management_port": "", "management_protocol": "",
            "operating_system": "", "ssh_fingerprint": "", "ownership": "unspecified",
        }, "acct_b")
        plugin = SimpleNamespace(_store=self.store)
        handlers = build_read_action_handlers(plugin)
        manifest_path = Path(__file__).parents[1] / "servers_manager" / "manifest.json"
        raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.manifest = self.manifest_from_mapping(raw_manifest)
        self.actions = {}
        for declaration in action_declarations():
            from core.assistant_actions import parse_assistant_action
            action = parse_assistant_action(declaration, plugin_id=self.manifest.name,
                plugin_permissions=("servers-manager:inventory.read",))
            self.actions[action.id] = action
        self.handlers = {f"servers-manager.{key}": value for key, value in handlers.items()}
        self.identity = self.Identity("synthetic-superadmin", None, "superadmin")
        self.audit = SimpleNamespace(events=[])
        self.audit.emit = lambda event, fields: self.audit.events.append((event, dict(fields)))

        class Policy:
            def authorize(_self, request):
                allowed = (
                    request.identity.role == "superadmin"
                    and request.permission == "servers-manager:inventory.read"
                    and request.client is not None
                    and request.client.access_account_id in {"acct_a", "acct_b"}
                )
                return self.AuthorizationDecision(allowed)

        self.broker = self.AssistantActionBroker(
            actions=self.actions, handlers=self.handlers,
            plugin_states={"servers-manager": "enabled"},
            identity=lambda: self.identity, client_context=lambda: None,
            authorization=Policy(), audit=self.audit,
            oauth_context=lambda: {"client_id": "synthetic-mcp-client",
                "scopes": ["mcp:read"], "session_version": 1,
                "account_ids": ["acct_a"], "family_id": "synthetic-oauth-family"},
            oauth_account_context=lambda _principal, account_id: self.ClientContext(
                account_id, account_id),
            oauth_family_is_active=lambda _family_id, _client_id: True,
            availability_check=lambda action, _client:
                action.service == "servers-manager.inventory",
            audit_reference=lambda value: "synthetic-" + value,
        )

    def test_core_broker_dispatches_read_only_account_scoped_action(self):
        discovered = self.broker.discover()
        self.assertIn("servers-manager.inventory.search", {item["id"] for item in discovered})
        summary = self.broker.invoke(
            "servers-manager.inventory.summary", {}, target_account_id="acct_a",
            idempotency_key="synthetic-summary-key-0001")
        self.assertEqual(next(row["count"] for row in summary["counts"]
                              if row["resource_type"] == "server"), 1)
        result = self.broker.invoke(
            "servers-manager.inventory.search", {"query": "synthetic"},
            target_account_id="acct_a", idempotency_key="synthetic-read-key-0002")
        names = {item["name"] for item in result["items"]}
        self.assertEqual(names, {"Synthetic A only"})
        local_id = result["items"][0]["local_id"]
        detail = self.broker.invoke(
            "servers-manager.resource.get", {"resource_type": "server", "local_id": local_id},
            target_account_id="acct_a", idempotency_key="synthetic-detail-key-0001")
        self.assertEqual(detail["resource"]["local_id"], local_id)
        relations = self.broker.invoke(
            "servers-manager.resource.relationships",
            {"resource_type": "server", "local_id": local_id},
            target_account_id="acct_a", idempotency_key="synthetic-relations-key-0001")
        self.assertEqual(relations["resource"]["local_id"], local_id)
        with self.assertRaises(self.ActionDenied):
            self.broker.invoke(
                "servers-manager.inventory.search", {"query": "synthetic"},
                target_account_id="acct_b", idempotency_key="synthetic-read-key-0003")

    def test_candidate_write_schemas_match_core_resource_reference_contract(self):
        from core.assistant_actions import parse_assistant_action
        declarations = mutation_action_declarations()
        self.assertEqual(len(declarations), 32)
        resource_types = tuple(item["id"] for item in
            json.loads((Path(__file__).parents[1] / "servers_manager" /
                        "manifest.json").read_text(encoding="utf-8"))["resource_registry"]["types"])
        for declaration in declarations:
            parse_assistant_action(declaration, plugin_id="servers-manager",
                plugin_permissions=("servers-manager:inventory.write",
                    "servers-manager:inventory.archive", "servers-manager:inventory.associate"),
                plugin_resource_types=resource_types)
        self.assertFalse(json.loads((Path(__file__).parents[1] / "servers_manager" /
                                    "manifest.json").read_text(encoding="utf-8")).get("assistant_actions"))


if __name__ == "__main__":
    unittest.main()
