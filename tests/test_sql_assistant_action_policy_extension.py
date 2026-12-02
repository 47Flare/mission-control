import unittest
from types import SimpleNamespace

from core.resource_authorization import (
    AssistantActionTargetPolicy,
    PluginResourceAuthorizationPolicy,
    ResourceOperationPolicy,
    merge_sql_manager_assistant_action_extension,
    standalone_sql_manager_authorization_policy,
)
from core.standalone import (
    StandaloneConfigurationError,
    _resource_authorization_policies_for_specs,
)


ACTION_ID = "sql-manager.database.associate"


def _extension(**overrides):
    target_values = {
        "command_plugin_id": "sql-manager",
        "command_service_key": "sql-manager.sql",
        "capability": "sql-manager:manage",
        "oauth_scope": "mcp:admin",
        "target_provider_id": "sql-manager",
        "target_resource_type": "database",
        "target_service_key": "sql-manager.sql",
        "relation_type": "sql-manager.database-account-association.v1",
        "confirmation_class": "privileged",
        "slots": ("source", "destination"),
    }
    target_values.update(overrides.pop("target", {}))
    operation_values = {
        "permission": "sql-manager:manage",
        "required_permissions": ("sql-manager:manage",),
        "methods": ("POST",),
        "max_ttl_seconds": 300,
        "assistant_action_versions": {ACTION_ID: "1.0.0"},
        "assistant_action_target_slots": {
            ACTION_ID: ("source", "destination")},
        "assistant_action_policy_revisions": {
            ACTION_ID: "patricia-sql-database-assoc-v1"},
        "assistant_action_target_bindings": {
            ACTION_ID: AssistantActionTargetPolicy(**target_values)},
    }
    operation_values.update(overrides)
    return PluginResourceAuthorizationPolicy(
        plugin_id="sql-manager", service_key="sql-manager.sql",
        resource_type="database",
        operations={"admin": ResourceOperationPolicy(**operation_values)})


class SqlAssistantActionPolicyExtensionTests(unittest.TestCase):
    def test_exact_extension_adds_only_admin_and_preserves_existing_operations(self):
        base = standalone_sql_manager_authorization_policy()
        merged = merge_sql_manager_assistant_action_extension(base, (_extension(),))
        self.assertEqual(set(merged.operations), {"view", "manage", "delete", "sql-write", "admin"})
        self.assertIs(merged.operations["view"], base.operations["view"])
        self.assertEqual(merged.operations["admin"].assistant_action_versions,
                         {ACTION_ID: "1.0.0"})

    def test_substituted_tuple_values_fail_closed(self):
        variants = (
            {"permission": "sql-manager:view"},
            {"required_permissions": ("sql-manager:manage", "admin:accounts:view")},
            {"methods": ("GET",)},
            {"max_ttl_seconds": 301},
            {"assistant_action_versions": {ACTION_ID: "1.0.1"}},
        )
        for variant in variants:
            with self.subTest(variant=variant):
                with self.assertRaises(ValueError):
                    merge_sql_manager_assistant_action_extension(
                        standalone_sql_manager_authorization_policy(),
                        (_extension(**variant),))

    def test_substituted_target_policy_fails_closed(self):
        variants = (
            {"relation_type": "servers-manager.inventory-account-association.v1"},
            {"target_service_key": "sql-manager.other"},
            {"target_resource_type": "site"},
            {"oauth_scope": "mcp:write"},
            {"confirmation_class": "standard"},
        )
        for variant in variants:
            with self.subTest(variant=variant):
                with self.assertRaises(ValueError):
                    merge_sql_manager_assistant_action_extension(
                        standalone_sql_manager_authorization_policy(),
                        (_extension(target=variant),))

    def test_standalone_composition_merges_only_configured_sql_extension(self):
        base = standalone_sql_manager_authorization_policy()
        policies = _resource_authorization_policies_for_specs([
            SimpleNamespace(name="sql-manager", resource_authorization_policies=(_extension(),)),
        ])
        self.assertEqual(set(policies["sql-manager"].operations),
                         {"view", "manage", "delete", "sql-write", "admin"})
        unchanged = _resource_authorization_policies_for_specs([
            SimpleNamespace(name="sql-manager", resource_authorization_policies=()),
        ])
        self.assertEqual(unchanged["sql-manager"], base)

    def test_unrelated_plugin_policy_conflict_remains_rejected(self):
        other = PluginResourceAuthorizationPolicy(
            plugin_id="other-plugin", service_key="other-plugin.api",
            resource_type="database",
            operations={"view": ResourceOperationPolicy(
                permission="other-plugin:view",
                required_permissions=("other-plugin:view",), methods=("POST",))})
        with self.assertRaises(StandaloneConfigurationError):
            _resource_authorization_policies_for_specs([
                SimpleNamespace(name="other-plugin", resource_authorization_policies=(other,)),
                SimpleNamespace(name="other-plugin", resource_authorization_policies=(other,)),
            ])


if __name__ == "__main__":
    unittest.main()
