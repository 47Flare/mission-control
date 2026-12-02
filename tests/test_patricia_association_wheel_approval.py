from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types
import unittest


MODULE = Path(__file__).parents[1] / "dev" / "standalone_plugin_deploy.py"
SPEC = importlib.util.spec_from_file_location("standalone_plugin_deploy_patricia_test", MODULE)
DEPLOY = importlib.util.module_from_spec(SPEC)
if "fcntl" not in sys.modules:
    sys.modules["fcntl"] = types.ModuleType("fcntl")
SPEC.loader.exec_module(DEPLOY)


def manifest_pair(plugin: str) -> tuple[dict, dict]:
    approved = DEPLOY.PATRICIA_ASSOCIATION_WHEELS[plugin]
    previous = {
        "name": plugin,
        "version": approved["previous_version"],
        "permissions": ([] if plugin == "servers-manager" else
                        [approved["association"][0]]),
        "services": ["servers-manager.inventory" if plugin == "servers-manager"
                     else "sql-manager.sql" if plugin == "sql-manager"
                     else "domain-watcher.domains"],
        "resource_registry": {"types": [], "relations": []},
    }
    candidate = {**previous, "version": approved["version"],
                 "assistant_actions": []}
    permissions = set(previous["permissions"]) | approved["permission_additions"]
    candidate["permissions"] = sorted(permissions)
    action_id = approved.get("association_id")
    ids = approved["action_ids"]
    expected = approved["association"]
    actions = []
    for item_id in sorted(ids):
        if plugin == "servers-manager":
            resource_type = item_id.split(".", 1)[0]
        elif item_id == action_id:
            resource_type = "database" if plugin == "sql-manager" else "domain"
        else:
            resource_type = None
        is_assoc = (item_id == action_id if action_id else item_id.endswith("associate_account"))
        capability, service, scope, effect, risk, oauth_scope = expected if is_assoc else (
            "existing:view", previous["services"][0], "account", "read", "low", "mcp:read")
        actions.append({
            "id": item_id, "version": "1.0.0", "capability": capability,
            "service": service, "scope": scope, "effect": effect, "risk": risk,
            "oauth_scope": oauth_scope, "resource_type": resource_type,
            "confirmation_required": is_assoc,
            "operation": "admin" if is_assoc else "read",
        })
    candidate["assistant_actions"] = actions
    return previous, candidate


class PatriciaAssociationWheelApprovalTests(unittest.TestCase):
    def approve(self, plugin: str, previous: dict, candidate: dict,
                *, version: str | None = None, sha256: str | None = None) -> bool:
        item = DEPLOY.PATRICIA_ASSOCIATION_WHEELS[plugin]
        return DEPLOY._approved_patricia_association_contract_update(
            plugin, version or item["version"], sha256 or item["sha256"],
            previous, candidate)

    def test_exact_candidate_manifest_deltas_are_approved(self):
        for plugin in DEPLOY.PATRICIA_ASSOCIATION_WHEELS:
            with self.subTest(plugin=plugin):
                previous, candidate = manifest_pair(plugin)
                self.assertTrue(self.approve(plugin, previous, candidate))

    def test_wrong_digest_predecessor_or_plugin_version_is_denied(self):
        previous, candidate = manifest_pair("servers-manager")
        self.assertFalse(self.approve("servers-manager", previous, candidate,
                                      sha256="0" * 64))
        previous["version"] = "1.5.14"
        self.assertFalse(self.approve("servers-manager", previous, candidate))
        previous, candidate = manifest_pair("servers-manager")
        self.assertFalse(self.approve("servers-manager", previous, candidate,
                                      version="1.5.17"))

    def test_extra_action_permission_or_manifest_delta_is_denied(self):
        previous, candidate = manifest_pair("servers-manager")
        candidate["assistant_actions"].append(dict(candidate["assistant_actions"][0],
                                                   id="global.list"))
        self.assertFalse(self.approve("servers-manager", previous, candidate))
        previous, candidate = manifest_pair("servers-manager")
        candidate["permissions"].append("admin:all")
        self.assertFalse(self.approve("servers-manager", previous, candidate))
        previous, candidate = manifest_pair("sql-manager")
        candidate["configuration"] = {"unexpected": True}
        self.assertFalse(self.approve("sql-manager", previous, candidate))

    def test_association_must_remain_critical_resource_write_and_confirmed(self):
        previous, candidate = manifest_pair("domain-watcher")
        action = next(item for item in candidate["assistant_actions"]
                      if item["id"] == "domain.associate_account")
        action["risk"] = "low"
        self.assertFalse(self.approve("domain-watcher", previous, candidate))
        previous, candidate = manifest_pair("sql-manager")
        action = next(item for item in candidate["assistant_actions"]
                      if item["id"] == "database.associate")
        action["confirmation_required"] = False
        self.assertFalse(self.approve("sql-manager", previous, candidate))


if __name__ == "__main__":
    unittest.main()
