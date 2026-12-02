from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace

from flask import Flask, session

from core.contracts import ClientContext, Identity
from core.resource_authorization import (
    AssistantActionTargetPolicy, PluginResourceAuthorizationPolicy, ResourceAuthorizationDenied,
    ResourceOperationPolicy, SQLiteResourceAuthorizationProvider,
)


class _Identity:
    def current_identity(self):
        if session.get("role") == "superadmin":
            return Identity("admin-1", None, "superadmin", True)
        if session.get("role") == "client":
            return Identity("client-1", "acct-a", "client", True)
        return None


class ResourceAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Flask(__name__)
        self.app.secret_key = "synthetic-test-key-for-resource-auth"
        self.now = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
        self.state = {"account": True, "service": True, "plugin": True,
                      "resource": True, "permissions": True,
                      "admin": True, "admin_permission": True, "family": True,
                      "target_relation": True}
        self.audit_events = []
        resource_owners = {"db-a": "acct-a", "db-b": "acct-b"}
        operations = {
            "view": ResourceOperationPolicy(
                "sql-manager:view", ("sql-manager:view",), ("POST",),
                gateway_methods=("GET", "HEAD"), max_ttl_seconds=120,
                gateway_targets=("sql-manager.database",)),
            "manage": ResourceOperationPolicy(
                "sql-manager:manage", ("sql-manager:manage",), ("POST",)),
            "create": ResourceOperationPolicy(
                "sql-manager:manage", ("sql-manager:manage",), ("POST",),
                assistant_action_versions={"sql-manager.database.create": "1.0.0"}),
            "read": ResourceOperationPolicy(
                "sql-manager:view", ("sql-manager:view",), ("GET",),
                assistant_action_versions={"sql-manager.database.lookup": "1.0.0"}),
            "admin": ResourceOperationPolicy(
                "sql-manager:manage", ("sql-manager:manage",), ("POST",),
                assistant_action_versions={
                    "sql-manager.database.admin": "1.0.0",
                    "sql-manager.database.associate": "1.0.0"},
                assistant_action_target_slots={
                    "sql-manager.database.associate": ("source", "destination")},
                assistant_action_policy_revisions={
                    "sql-manager.database.associate": "patricia-assoc-v1"},
                assistant_action_target_bindings={
                    "sql-manager.database.associate": AssistantActionTargetPolicy(
                        command_plugin_id="sql-manager",
                        command_service_key="sql-manager.sql",
                        capability="sql-manager:manage", oauth_scope="mcp:admin",
                        target_provider_id="sql-manager",
                        target_resource_type="database",
                        target_service_key="sql-manager.sql",
                        relation_type="servers-manager.account-association.v1",
                        confirmation_class="privileged")}),
            "delete": ResourceOperationPolicy(
                "sql-manager:delete", ("sql-manager:delete",), ("POST",)),
            "sql-write": ResourceOperationPolicy(
                "sql-manager:sql-write",
                ("sql-manager:view", "sql-manager:sql-write"),
                ("POST",), gateway_methods=("GET", "HEAD", "POST"),
                max_ttl_seconds=120,
                gateway_targets=("sql-manager.database.write",)),
        }
        self.policy = PluginResourceAuthorizationPolicy(
            "sql-manager", "sql-manager.sql", "database", operations)
        self.provider = SQLiteResourceAuthorizationProvider(
            Path(self.temp.name) / "resource-auth.sqlite3",
            policies={"sql-manager": self.policy}, identity=_Identity(),
            account_context_resolver=lambda account: (
                ClientContext(account, account) if self.state["account"]
                and account in {"acct-a", "acct-b"} else None),
            account_is_active=lambda account: self.state["account"],
            services_for_account=lambda account: ([{
                "id": f"service-{account}", "plugin_id": "sql-manager",
                "service_key": "sql-manager.sql", "status": "active",
                "catalog_status": "active"}] if self.state["service"] else []),
            service_is_active=lambda account, service, plugin: self.state["service"]
                and service == f"service-{account}" and plugin == "sql-manager",
            plugin_is_active=lambda plugin: self.state["plugin"] and plugin == "sql-manager",
            resource_is_active=lambda **kwargs: (
                self.state["resource"]
                and resource_owners.get(kwargs["resource_id"]) == kwargs["account_id"]
                and kwargs["plugin_id"] == "sql-manager"
                and kwargs["service_id"] == f"service-{kwargs['account_id']}"
                and kwargs["resource_type"] == "database"
            ),
            admin_authorize=lambda identity, context, policy, operation, resource: (
                self.state["admin_permission"] is True
                and identity.role == "superadmin" and context.access_account_id in
                {"acct-a", "acct-b"}),
            admin_authorization_is_live=lambda **values: (
                self.state["admin"] is True
                and values["actor_id"] == "admin-1"
                and values["session_version"] == 7
                and values["account_id"] in {"acct-a", "acct-b"}
                and resource_owners.get(values["resource_id"]) == values["account_id"]),
            assistant_action_admin_authorization_is_live=lambda **values: (
                self.state["admin"] is True
                and values["actor_id"] == "admin-1"
                and values["session_version"] == 7
                and values["account_id"] in {"acct-a", "acct-b"}
                and (values["resource_id"] == values["account_id"]
                     or resource_owners.get(values["resource_id"])
                        == values["account_id"])),
            assistant_action_targets_are_live=lambda **values: (
                self.state["target_relation"] is True
                and values["targets"].for_slot("source").resource_id == "db-a"
                and values["targets"].for_slot("source").revision == "rev-a"
                and values["targets"].for_slot("destination").account_id == "acct-b"
                and values["targets"].for_slot("destination").revision == "acct-rev-b"),
            plugin_permission_is_declared=lambda plugin, permission: (
                self.state["permissions"] and plugin == "sql-manager"
                and permission in self.policy.operations[
                    "sql-write" if permission == "sql-manager:sql-write"
                    else permission.split(":", 1)[1]].required_permissions
                if permission == "sql-manager:sql-write" else
                self.state["permissions"] and plugin == "sql-manager"
                and any(op.permission == permission
                        for op in self.policy.operations.values())),
            audit=lambda event, fields: self.audit_events.append((event, dict(fields))),
            oauth_family_is_active=lambda family, client: (
                self.state["family"] is True
                and family == "family-a" and client == "client-a"),
            clock=lambda: self.now)
        self.port = self.provider.for_plugin(
            "sql-manager",
            permissions=("sql-manager:view", "sql-manager:manage",
                         "sql-manager:delete", "sql-manager:sql-write"),
            services=("sql-manager.sql",), resource_types=("database",))

    def _admin_session(self):
        session.update({"role": "superadmin",
                        "standalone_gateway_binding": "synthetic-binding",
                        "standalone_session_version": 7})

    @staticmethod
    def _assistant_action(operation="create", *, action_id=None, oauth_scope="mcp:write"):
        return SimpleNamespace(
            id=action_id or f"sql-manager.database.{operation}",
            version="1.0.0", operation=operation, capability="sql-manager:manage",
            oauth_scope=oauth_scope, scope="resource", resource_type="database",
            service="sql-manager.sql")

    def _issue_assistant_grant(self, action=None, **changes):
        arguments = {
            "action": action or self._assistant_action(),
            "account_id": "acct-a", "resource_id": "db-a",
            "client_id": "client-a", "family_id": "family-a",
            "account_ids": ("acct-a", "acct-b"),
            "oauth_scopes": ("mcp:read", "mcp:write"),
            "session_version": 7,
        }
        arguments.update(changes)
        return self.provider.issue_assistant_action_grant(**arguments)

    @staticmethod
    def _association_targets(destination="acct-b"):
        from core.resource_authorization import (
            AssistantActionTargetBinding, AuthorizedActionTargets)
        return AuthorizedActionTargets((
            AssistantActionTargetBinding(
                "source", "resource", "database", "db-a", "acct-a",
                "service-acct-a", "rev-a"),
            AssistantActionTargetBinding(
                "destination", "account", "account", destination, destination,
                f"service-{destination}",
                "acct-rev-b" if destination == "acct-b" else "acct-rev-c"),
        ))

    @staticmethod
    def _association_action():
        return SimpleNamespace(
            id="sql-manager.database.associate", version="1.0.0",
            operation="admin", capability="sql-manager:manage",
            oauth_scope="mcp:admin", scope="resource", resource_type="database",
            service="sql-manager.sql", risk="critical", effect="write",
            confirmation_required=True)

    def test_multi_target_grant_binds_both_consented_targets_and_revalidates(self):
        from core.resource_authorization import AssistantActionTargetBinding, AuthorizedActionTargets
        action = self._association_action()
        targets = self._association_targets()
        principal = SimpleNamespace(
            identity=Identity("admin-1", None, "superadmin", True),
            oauth_family_id="family-a", client_id="client-a", session_version=7,
            oauth_scopes=frozenset({"mcp:read", "mcp:admin"}),
            account_ids=("acct-a", "acct-b"))
        context = ClientContext("acct-a", "acct-a", True)
        with self.app.test_request_context("/dashboard/assistant-actions/op/confirm",
                                           method="GET"):
            self._admin_session()
            self.assertTrue(self.provider.preflight_assistant_action_targets(
                principal=principal, action=action, client_context=context,
                targets=targets))
            self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
                principal=principal, action=action, client_context=context,
                targets=targets, request_digest="a" * 64,
                idempotency_key="association_request_001"))
        with self.app.test_request_context("/dashboard/assistant-actions/op/confirm",
                                           method="POST"):
            self._admin_session()
            grant = self.provider.issue_assistant_action_target_grant(
                action=action, targets=targets, client_id="client-a",
                family_id="family-a", account_ids=("acct-a", "acct-b"),
                oauth_scopes=("mcp:read", "mcp:admin"), session_version=7,
                request_digest="a" * 64, idempotency_key="association_request_001")
        self.assertTrue(grant.authorization_ref)
        self.assertTrue(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_001"))
        # A consented but different destination is a different authorization.
        changed_destination = self._association_targets("acct-c")
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context,
            targets=changed_destination, request_digest="a" * 64,
            idempotency_key="association_request_001"))
        changed_revision = self._association_targets()
        from dataclasses import replace
        changed_revision = AuthorizedActionTargets((
            replace(changed_revision.bindings[0], revision="rev-2"),
            changed_revision.bindings[1]))
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context,
            targets=changed_revision, request_digest="a" * 64,
            idempotency_key="association_request_001"))
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_002"))
        self.state["service"] = False
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_001"))
        self.state["service"] = True
        self.now += timedelta(seconds=301)
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_001"))
        self.now -= timedelta(seconds=301)
        self.state["target_relation"] = False
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_001"))
        self.state["target_relation"] = True
        saved_policy = self.provider.policies[("sql-manager", "sql-manager.sql", "database")]
        changed_operation = ResourceOperationPolicy(
            "sql-manager:manage", ("sql-manager:manage",), ("POST",),
            assistant_action_versions={
                "sql-manager.database.admin": "1.0.0",
                "sql-manager.database.associate": "1.0.0"},
            assistant_action_target_slots={
                "sql-manager.database.associate": ("source", "destination")},
            assistant_action_policy_revisions={
                "sql-manager.database.associate": "patricia-assoc-v2"},
            assistant_action_target_bindings={
                "sql-manager.database.associate": AssistantActionTargetPolicy(
                    command_plugin_id="sql-manager",
                    command_service_key="sql-manager.sql",
                    capability="sql-manager:manage", oauth_scope="mcp:admin",
                    target_provider_id="sql-manager", target_resource_type="database",
                    target_service_key="sql-manager.sql",
                    relation_type="servers-manager.account-association.v1",
                    confirmation_class="privileged")})
        self.provider.policies[("sql-manager", "sql-manager.sql", "database")] = (
            PluginResourceAuthorizationPolicy(
                "sql-manager", "sql-manager.sql", "database", {
                    **saved_policy.operations, "admin": changed_operation}))
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_001"))
        self.provider.policies[("sql-manager", "sql-manager.sql", "database")] = saved_policy
        self.state["family"] = False
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_001"))
        self.state["family"] = True
        self.provider.revoke_assistant_action_family_internal("family-a", "client-a")
        self.assertFalse(self.provider.revalidate_assistant_action_target_grant(
            principal=principal, action=action, client_context=context, targets=targets,
            request_digest="a" * 64, idempotency_key="association_request_001"))
        self.assertTrue(any(event == "resource_authorization.allowed"
                            for event, _fields in self.audit_events))
        self.assertTrue(any(event == "resource_authorization.denied"
                            for event, _fields in self.audit_events))
        # Audit records and callbacks only receive a digest for the set.
        self.assertFalse(any("db-a" in str(fields) or "acct-b" in str(fields)
                             for _event, fields in self.audit_events))

    def test_target_policy_separates_command_and_resource_provider_exactly(self):
        from dataclasses import replace
        action = self._association_action()
        targets = self._association_targets()
        principal = SimpleNamespace(
            identity=Identity("admin-1", None, "superadmin", True),
            oauth_family_id="family-a", client_id="client-a", session_version=7,
            oauth_scopes=frozenset({"mcp:read", "mcp:admin"}),
            account_ids=("acct-a", "acct-b"))
        context = ClientContext("acct-a", "acct-a", True)
        target_policy = self.provider.assistant_action_target_binding(action)
        self.assertEqual(self.provider.assistant_action_confirmation_policy(action),
                         ("privileged", "patricia-assoc-v1"))
        self.assertEqual((target_policy.command_plugin_id,
                          target_policy.command_service_key,
                          target_policy.target_provider_id,
                          target_policy.target_service_key),
                         ("sql-manager", "sql-manager.sql", "sql-manager",
                          "sql-manager.sql"))
        wrong_scope = SimpleNamespace(**{**vars(action), "oauth_scope": "mcp:write"})
        self.assertFalse(self.provider.preflight_assistant_action_targets(
            principal=principal, action=wrong_scope, client_context=context,
            targets=targets))
        underdeclared = SimpleNamespace(**{**vars(action), "risk": "low"})
        self.assertEqual(self.provider.assistant_action_confirmation_policy(underdeclared),
                         ("invalid", "invalid"))
        for changes in ({"confirmation_required": False}, {"effect": "read"}):
            forged = SimpleNamespace(**{**vars(action), **changes})
            self.assertEqual(self.provider.assistant_action_confirmation_policy(forged),
                             ("invalid", "invalid"))
        with self.assertRaises(ValueError):
            replace(target_policy, confirmation_class="standard")
        policy_key = ("sql-manager", "sql-manager.sql", "database")
        original_policy = self.provider.policies[policy_key]
        original_operation = original_policy.operations["admin"]
        no_target_operation = ResourceOperationPolicy(
            original_operation.permission, original_operation.required_permissions,
            original_operation.methods,
            assistant_action_versions=original_operation.assistant_action_versions)
        self.provider.policies[policy_key] = PluginResourceAuthorizationPolicy(
            "sql-manager", "sql-manager.sql", "database",
            {**original_policy.operations, "admin": no_target_operation})
        self.assertIsNone(self.provider.assistant_action_confirmation_policy(action))
        self.provider.policies[policy_key] = original_policy
        wrong_target = replace(target_policy, target_provider_id="domain-watcher",
                               target_service_key="domain-watcher.domains")
        changed_operation = ResourceOperationPolicy(
            original_operation.permission, original_operation.required_permissions,
            original_operation.methods,
            assistant_action_versions=original_operation.assistant_action_versions,
            assistant_action_target_slots=original_operation.assistant_action_target_slots,
            assistant_action_policy_revisions=(
                original_operation.assistant_action_policy_revisions),
            assistant_action_target_bindings={action.id: wrong_target})
        self.provider.policies[policy_key] = PluginResourceAuthorizationPolicy(
            "sql-manager", "sql-manager.sql", "database",
            {**original_policy.operations, "admin": changed_operation})
        self.assertFalse(self.provider.preflight_assistant_action_targets(
            principal=principal, action=action, client_context=context,
            targets=targets))
        self.provider.policies[policy_key] = original_policy

    def test_multi_target_grant_fails_closed_for_nonconsented_or_malformed_target(self):
        action = self._association_action()
        targets = self._association_targets()
        principal = SimpleNamespace(
            identity=Identity("admin-1", None, "superadmin", True),
            oauth_family_id="family-a", client_id="client-a", session_version=7,
            oauth_scopes=frozenset({"mcp:read", "mcp:admin"}),
            account_ids=("acct-a",))
        with self.app.test_request_context("/oauth/mcp/v1/actions", method="GET"):
            self._admin_session()
            self.assertFalse(self.provider.preflight_assistant_action_targets(
                principal=principal, action=action,
                client_context=ClientContext("acct-a", "acct-a", True),
                targets=targets))
            self.state["family"] = True
            self.provider._assistant_action_targets_are_live = None
            principal.account_ids = ("acct-a", "acct-b")
            self.assertFalse(self.provider.preflight_assistant_action_targets(
                principal=principal, action=action,
                client_context=ClientContext("acct-a", "acct-a", True),
                targets=targets))
        with self.assertRaises(ValueError):
            from core.resource_authorization import AssistantActionTargetBinding
            AssistantActionTargetBinding(
                "source", "resource", "database", "db-a", "acct-a", None, "rev-a")

    def test_oauth_bound_assistant_grant_is_exact_and_revalidated(self):
        action = self._assistant_action()
        principal = SimpleNamespace(
            identity=Identity("admin-1", None, "superadmin", True),
            oauth_family_id="family-a", client_id="client-a", session_version=7,
            oauth_scopes=frozenset({"mcp:read", "mcp:write"}),
            account_ids=("acct-a", "acct-b"),
        )
        context_a = ClientContext("acct-a", "acct-a", True)
        admin_identity = Identity("admin-1", None, "superadmin", True)
        with self.app.test_request_context("/dashboard/assistant-actions/op/confirm",
                                           method="GET"):
            self._admin_session()
            self.assertTrue(self.provider.preflight_assistant_action_grant(
                identity=admin_identity, client_context=context_a,
                action=action, account_id="acct-a", resource_id=None,
                client_id="client-a", family_id="family-a",
                account_ids=("acct-a", "acct-b"),
                oauth_scopes=("mcp:read", "mcp:write"), session_version=7))
        # A GET/preflight permits confirmation UX only; it creates no grant.
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=context_a,
            resource_id="db-a"))
        with self.app.test_request_context("/dashboard/assistant-actions/op/confirm",
                                           method="POST"):
            self._admin_session()
            grant = self._issue_assistant_grant(action)
            self.assertTrue(grant.authorization_ref)
        self.assertTrue(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=context_a,
            resource_id="db-a"))
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=ClientContext("acct-b", "acct-b"),
            resource_id="db-b"))
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=SimpleNamespace(**{**vars(principal), "account_ids": ("acct-b",)}),
            action=action, client_context=context_a, resource_id="db-a"))
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=context_a,
            resource_id="db-b"))
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=SimpleNamespace(**{**vars(principal), "identity":
                Identity("admin-1", None, "client", True)}),
            action=action, client_context=context_a, resource_id="db-a"))
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=self._assistant_action("admin"),
            client_context=context_a, resource_id="db-a"))
        self.assertTrue(any(event == "resource_authorization.allowed"
                            for event, _fields in self.audit_events))
        self.assertTrue(any(event == "resource_authorization.denied"
                            for event, _fields in self.audit_events))

    def test_superadmin_resource_read_preflight_is_consent_and_owner_scoped_without_grant(self):
        action = SimpleNamespace(
            id="sql-manager.database.lookup", version="1.0.0", operation="read",
            capability="sql-manager:view", oauth_scope="mcp:read", scope="resource",
            resource_type="database", service="sql-manager.sql", effect="read")
        args = {
            "identity": Identity("admin-1", None, "superadmin", True),
            "client_context": ClientContext("acct-a", "acct-a", True),
            "action": action, "account_id": "acct-a", "resource_id": "db-a",
            "client_id": "client-a", "family_id": "family-a",
            "account_ids": ("acct-a",), "oauth_scopes": ("mcp:read",),
            "session_version": 7,
        }
        with self.app.test_request_context("/oauth/mcp/v1/actions", method="GET"):
            self._admin_session()
            self.assertTrue(self.provider.preflight_assistant_action_grant(**args))
            self.assertFalse(self.provider.preflight_assistant_action_grant(
                **{**args, "resource_id": "db-b"}))
            self.assertFalse(self.provider.preflight_assistant_action_grant(
                **{**args, "account_id": "acct-b",
                   "client_context": ClientContext("acct-b", "acct-b", True),
                   "resource_id": "db-b"}))
            self.state["family"] = False
            self.assertFalse(self.provider.preflight_assistant_action_grant(**args))
        db = sqlite3.connect(self.provider.path)
        try:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM assistant_action_resource_authorizations"
            ).fetchone()[0], 0)
        finally:
            db.close()

    def test_assistant_grant_expiry_family_revocation_and_audit_failure_fail_closed(self):
        action = self._assistant_action()
        with self.app.test_request_context("/dashboard/assistant-actions/op/confirm",
                                           method="POST"):
            self._admin_session()
            self._issue_assistant_grant(action)
        principal = SimpleNamespace(
            identity=Identity("admin-1", None, "superadmin", True),
            oauth_family_id="family-a", client_id="client-a", session_version=7,
            oauth_scopes=frozenset({"mcp:read", "mcp:write"}),
            account_ids=("acct-a", "acct-b"),
        )
        context = ClientContext("acct-a", "acct-a", True)
        self.now += timedelta(seconds=301)
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=context,
            resource_id="db-a"))
        self.now -= timedelta(seconds=301)
        self.state["family"] = False
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=context,
            resource_id="db-a"))
        self.state["family"] = True
        self.assertEqual(self.provider.revoke_assistant_action_family_internal(
            "family-a", "client-a"), 1)
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=context,
            resource_id="db-a"))

        self._audit = self.provider._audit
        self.provider._audit = lambda *_args, **_kwargs: (_ for _ in ()).throw(
            RuntimeError("synthetic audit unavailable"))
        self.assertFalse(self.provider.revalidate_assistant_action_grant(
            principal=principal, action=action, client_context=context,
            resource_id="db-a"))
        self.provider._audit = self._audit

    def test_admin_operation_requires_mcp_admin_in_addition_to_action_scope(self):
        action = self._assistant_action("admin", oauth_scope="mcp:admin")
        with self.app.test_request_context("/dashboard/assistant-actions/op/confirm",
                                           method="POST"):
            self._admin_session()
            with self.assertRaises(ResourceAuthorizationDenied):
                self._issue_assistant_grant(action,
                    oauth_scopes=("mcp:read", "mcp:write"))
            grant = self._issue_assistant_grant(action,
                oauth_scopes=("mcp:read", "mcp:admin"))
            self.assertEqual(grant.operation, "admin")

    def test_preflight_is_exact_to_consent_account_action_version_and_live_session(self):
        action = self._assistant_action()
        args = {
            "identity": Identity("admin-1", None, "superadmin", True),
            "client_context": ClientContext("acct-a", "acct-a", True),
            "action": action, "account_id": "acct-a", "resource_id": "db-a",
            "client_id": "client-a", "family_id": "family-a",
            "account_ids": ("acct-a",), "oauth_scopes": ("mcp:read", "mcp:write"),
            "session_version": 7,
        }
        with self.app.test_request_context("/dashboard/assistant-actions/op/confirm",
                                           method="GET"):
            self._admin_session()
            self.assertTrue(self.provider.preflight_assistant_action_grant(**args))
            self.assertFalse(self.provider.preflight_assistant_action_grant(
                **{**args, "account_id": "acct-b"}))
            self.assertFalse(self.provider.preflight_assistant_action_grant(
                **{**args, "action": self._assistant_action(
                    action_id="sql-manager.database.create.other-version")}))
            self.assertFalse(self.provider.preflight_assistant_action_grant(
                **{**args, "session_version": 8}))
            self.state["admin_permission"] = False
            self.assertFalse(self.provider.preflight_assistant_action_grant(**args))
            self.state["admin_permission"] = True
        db = sqlite3.connect(self.provider.path)
        try:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM assistant_action_resource_authorizations"
            ).fetchone()[0], 0)
        finally:
            db.close()

    def test_explicit_grant_is_bound_to_operation_account_resource_and_session(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            grant = self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="manage")
            self.assertEqual(grant.operation, "manage")
            self.assertTrue(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="delete", resource_id="db-a"))
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-b"))
            session["standalone_session_version"] = 8
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))

    def test_foreign_or_unregistered_resource_never_grants(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            for account_id, resource_id in (("acct-a", "db-b"),
                                            ("acct-b", "db-missing")):
                with self.assertRaises(ResourceAuthorizationDenied):
                    self.port.authorize(
                        account_id=account_id, resource_type="database",
                        resource_id=resource_id,
                        service_key="sql-manager.sql", operation="manage")

    def test_valid_revalidation_is_account_scoped_for_synthetic_a_and_b(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            for account_id, resource_id in (("acct-a", "db-a"),
                                            ("acct-b", "db-b")):
                grant = self.port.authorize(
                    account_id=account_id, resource_type="database",
                    resource_id=resource_id, service_key="sql-manager.sql",
                    operation="manage")
                self.assertTrue(self.port.revalidate(
                    grant.authorization_ref, operation="manage",
                    resource_id=resource_id))
                self.assertFalse(self.port.revalidate(
                    grant.authorization_ref, operation="manage",
                    resource_id="db-b" if account_id == "acct-a" else "db-a"))

    def test_revalidation_audit_distinguishes_scope_state_and_expiry(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            grant = self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="manage", ttl_seconds=30)
            self.assertTrue(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-b"))
            self.assertEqual(self.audit_events[-1][1]["reason"], "resource_mismatch")
            self.assertNotIn("acct-a", repr(self.audit_events[-1][1]))
            self.assertNotIn("db-a", repr(self.audit_events[-1][1]))
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="delete", resource_id="db-a"))
            self.assertEqual(self.audit_events[-1][1]["reason"], "operation_mismatch")

            original_identity = self.provider._identity.current_identity
            self.provider._identity.current_identity = lambda: Identity(
                "another-admin", None, "superadmin", True)
            try:
                self.assertFalse(self.port.revalidate(
                    grant.authorization_ref, operation="manage", resource_id="db-a"))
                self.assertEqual(self.audit_events[-1][1]["reason"], "identity_mismatch")
            finally:
                self.provider._identity.current_identity = original_identity

            session["standalone_gateway_binding"] = "other-session-binding"
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "session_binding_mismatch")
            session["standalone_gateway_binding"] = "synthetic-binding"

            self.assertTrue(self.port.revoke(grant.authorization_ref))
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "authorization_revoked")

            expiring = self.port.authorize(
                account_id="acct-b", resource_type="database", resource_id="db-b",
                service_key="sql-manager.sql", operation="manage", ttl_seconds=30)
            self.now += timedelta(seconds=31)
            self.assertFalse(self.port.revalidate(
                expiring.authorization_ref, operation="manage", resource_id="db-b"))
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "authorization_expired")

    def test_revalidation_audit_distinguishes_live_account_permission_service_and_resource(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            grant = self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="manage")
            cases = (
                ("account", "account_inactive"),
                ("account_context", "account_context_invalid"),
                ("plugin", "plugin_inactive"),
                ("permissions", "permission_not_declared"),
                ("admin", "admin_authorization_revoked"),
                ("service", "service_association_changed"),
                ("resource", "resource_inactive_or_unowned"),
            )
            account_context = self.provider._account_context
            try:
                for state_key, expected_reason in cases:
                    if state_key == "account_context":
                        self.provider._account_context = lambda _account: None
                    else:
                        self.state[state_key] = False
                    self.assertFalse(self.port.revalidate(
                        grant.authorization_ref, operation="manage", resource_id="db-a"))
                    self.assertEqual(self.audit_events[-1][1]["reason"], expected_reason)
                    if state_key == "account_context":
                        self.provider._account_context = account_context
                    else:
                        self.state[state_key] = True
            finally:
                self.provider._account_context = account_context

    def test_client_wrong_method_or_undeclared_operation_denied(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            session.update({"role": "client",
                            "standalone_gateway_binding": "client-binding",
                            "standalone_session_version": 7})
            with self.assertRaises(ResourceAuthorizationDenied):
                self.port.authorize(
                    account_id="acct-a", resource_type="database", resource_id="db-a",
                    service_key="sql-manager.sql", operation="manage")
        with self.app.test_request_context("/sql-manager/admin/databases", method="GET"):
            self._admin_session()
            with self.assertRaises(ResourceAuthorizationDenied):
                self.port.authorize(
                    account_id="acct-a", resource_type="database", resource_id="db-a",
                    service_key="sql-manager.sql", operation="manage")

    def test_read_scope_issuance_requires_post_but_gateway_policy_is_read_only(self):
        with self.app.test_request_context("/sql-manager/admin/database", method="GET"):
            self._admin_session()
            with self.assertRaises(ResourceAuthorizationDenied):
                self.port.authorize(
                    account_id="acct-a", resource_type="database", resource_id="db-a",
                    service_key="sql-manager.sql", operation="view")
        with self.app.test_request_context("/sql-manager/admin/database", method="POST"):
            self._admin_session()
            grant = self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="view")
            self.assertTrue(self.port.revalidate(
                grant.authorization_ref, operation="view", resource_id="db-a"))
        from core.application_gateway import GatewayTargetPolicy
        unsafe_policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db.example.test",),
            launch_origins=("https://core.example.test",),
            methods=("GET", "HEAD", "POST"), admin_operation="view")
        self.assertFalse(self.provider.validate_gateway_policy(unsafe_policy))

    def test_expiry_service_revocation_and_session_logout_are_live(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            grant = self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="manage", ttl_seconds=30)
            self.state["service"] = False
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "service_association_changed")
            self.state["service"] = True
            self.state["admin"] = False
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "admin_authorization_revoked")
            self.state["admin"] = True
            self.now += timedelta(seconds=31)
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "authorization_expired")

            self.now -= timedelta(seconds=31)
            grant = self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="manage")
            self.assertEqual(self.provider.revoke_binding(
                "synthetic-binding", "logout"), 2)
            self.assertFalse(self.port.revalidate(
                grant.authorization_ref, operation="manage", resource_id="db-a"))

    def test_audit_contains_hashed_scope_only(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="manage")
        db = sqlite3.connect(self.provider.path)
        try:
            row = db.execute("SELECT actor_hash,account_hash,plugin_id,service_key,"
                             "resource_hash,operation,permission,result,reason "
                             "FROM resource_authorization_audit").fetchone()
            self.assertEqual((row[2], row[3], row[5], row[6], row[7], row[8]),
                             ("sql-manager", "sql-manager.sql", "manage",
                              "sql-manager:manage", "allowed", "issued"))
            self.assertNotIn("admin-1", row)
            self.assertNotIn("acct-a", row)
            self.assertNotIn("db-a", row)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            event, fields = self.audit_events[0]
            self.assertEqual(event, "resource_authorization.allowed")
            self.assertEqual(fields["operation"], "manage")
            self.assertNotIn("acct-a", repr(fields))
            self.assertNotIn("db-a", repr(fields))
        finally:
            db.close()

    def test_gateway_policy_must_be_explicitly_mapped(self):
        from core.application_gateway import GatewayTargetPolicy

        policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db.example.test",),
            launch_origins=("https://core.example.test",),
            methods=("GET", "HEAD"), admin_operation="view")
        self.assertTrue(self.provider.validate_gateway_policy(policy))
        write_policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db.example.test",),
            launch_origins=("https://core.example.test",),
            methods=("GET", "HEAD"),
            admin_operation="sql-write")
        self.assertFalse(self.provider.validate_gateway_policy(write_policy))

    def test_plugin_facade_resolves_multiple_services_without_cross_service_reuse(self):
        tenant_policy = PluginResourceAuthorizationPolicy(
            "accounting-manager", "accounting-manager.tenant-books",
            "financial-ledger", {
                "accounting.read": ResourceOperationPolicy(
                    "accounting:read", ("accounting:read",), ("POST",),
                    gateway_methods=("GET", "HEAD"),
                    gateway_targets=("accounting.tenant-books",)),
            })
        platform_policy = PluginResourceAuthorizationPolicy(
            "accounting-manager", "accounting-manager.platform-billing",
            "financial-ledger", {
                "accounting.read": ResourceOperationPolicy(
                    "accounting:read", ("accounting:read",), ("POST",),
                    gateway_methods=("GET", "HEAD"),
                    gateway_targets=("accounting.platform-billing",)),
            })
        policy_by_service = {
            tenant_policy.service_key: tenant_policy,
            platform_policy.service_key: platform_policy,
        }
        service_live = {tenant_policy.service_key: True,
                        platform_policy.service_key: True}
        resource_scope = {
            "tenant_books_a": (tenant_policy.service_key, "acct-a"),
            "tenant_books_b": (tenant_policy.service_key, "acct-b"),
            "platform_internal": (platform_policy.service_key, "acct-a"),
        }
        authorization_calls = []
        provider = SQLiteResourceAuthorizationProvider(
            Path(self.temp.name) / "multi-service.sqlite3",
            policies={"accounting-manager": (tenant_policy, platform_policy)},
            identity=_Identity(),
            account_context_resolver=lambda account: ClientContext(account, account),
            account_is_active=lambda _account: True,
            services_for_account=lambda account: [
                {"id": f"{key}:{account}", "plugin_id": "accounting-manager",
                 "service_key": key, "status": "active", "catalog_status": "active"}
                for key in policy_by_service],
            service_is_active=lambda account, service_id, plugin: (
                plugin == "accounting-manager"
                and service_id.endswith(":" + account)
                and service_live[service_id.rsplit(":", 1)[0]]),
            plugin_is_active=lambda plugin: plugin == "accounting-manager",
            resource_is_active=lambda **values: (
                values["plugin_id"] == "accounting-manager"
                and values["resource_type"] == "financial-ledger"
                and values["resource_id"] in resource_scope
                and values["service_id"].startswith(
                    resource_scope[values["resource_id"]][0] + ":")
                and values["account_id"] == resource_scope[values["resource_id"]][1]),
            admin_authorize=lambda identity, context, policy, _op, _resource: (
                authorization_calls.append(policy.service_key) is None
                and identity.role == "superadmin"),
            admin_authorization_is_live=lambda **values: (
                values["actor_id"] == "admin-1"
                and values["session_version"] == 7
                and values["account_id"] in {"acct-a", "acct-b"}
                and values["plugin_policy"].service_key
                    == resource_scope.get(values["resource_id"], (None,))[0]
                and resource_scope.get(values["resource_id"], (None, None))[1]
                    == values["account_id"]),
            plugin_permission_is_declared=lambda plugin, permission: (
                plugin == "accounting-manager" and permission == "accounting:read"),
            audit=lambda event, fields: self.audit_events.append((event, dict(fields))),
            clock=lambda: self.now)
        port = provider.for_plugin(
            "accounting-manager", permissions=("accounting:read",),
            services=tuple(policy_by_service), resource_types=("financial-ledger",))

        from core.application_gateway import GatewayTargetPolicy
        def gateway_policy(policy, target):
            return GatewayTargetPolicy(
                gateway_id="gateway-accounting", target_id=target,
                plugin_id="accounting-manager", service_key=policy.service_key,
                permission="accounting:read", resource_type="financial-ledger",
                allowed_origins=("https://accounting.example.test",),
                launch_origins=("https://core.example.test",),
                methods=("GET", "HEAD"), admin_operation="accounting.read")
        tenant_gateway = gateway_policy(tenant_policy, "accounting.tenant-books")
        platform_gateway = gateway_policy(platform_policy, "accounting.platform-billing")
        self.assertTrue(provider.validate_gateway_policy(tenant_gateway))
        self.assertTrue(provider.validate_gateway_policy(platform_gateway))
        self.assertFalse(provider.validate_gateway_policy(
            gateway_policy(tenant_policy, "accounting.platform-billing")))

        with self.app.test_request_context("/accounting-manager", method="POST"):
            self._admin_session()
            tenant = port.authorize(
                account_id="acct-a", service_key=tenant_policy.service_key,
                resource_type="financial-ledger", resource_id="tenant_books_a",
                operation="accounting.read")
            tenant_gateway_grant = provider.issue_gateway(
                context={"subject_id": "admin-1", "account_id": "acct-a",
                         "resource_id": "tenant_books_a", "role": "superadmin"},
                policy=tenant_gateway, operation="accounting.read",
                session_binding="synthetic-binding", session_version=7,
                request_method="POST")
            platform = port.authorize(
                account_id="acct-a", service_key=platform_policy.service_key,
                resource_type="financial-ledger", resource_id="platform_internal",
                operation="accounting.read")
            platform_gateway_grant = provider.issue_gateway(
                context={"subject_id": "admin-1", "account_id": "acct-a",
                         "resource_id": "platform_internal", "role": "superadmin"},
                policy=platform_gateway, operation="accounting.read",
                session_binding="synthetic-binding", session_version=7,
                request_method="POST")
            tenant_b = port.authorize(
                account_id="acct-b", service_key=tenant_policy.service_key,
                resource_type="financial-ledger", resource_id="tenant_books_b",
                operation="accounting.read")

            with self.assertRaises(ResourceAuthorizationDenied):
                port.authorize(
                    account_id="acct-a", service_key=tenant_policy.service_key,
                    resource_type="financial-ledger", resource_id="tenant_books_b",
                    operation="accounting.read")

            # Multi-service facades require the caller to identify the same
            # service/resource type on revalidation; ambiguity fails closed.
            self.assertFalse(port.revalidate(
                tenant.authorization_ref, operation="accounting.read",
                resource_id="tenant_books_a"))
            self.assertTrue(port.revalidate(
                tenant.authorization_ref, operation="accounting.read",
                resource_id="tenant_books_a", service_key=tenant_policy.service_key,
                resource_type="financial-ledger"))
            gateway_context = {"subject_id": "admin-1", "account_id": "acct-a",
                               "resource_id": "tenant_books_a", "role": "superadmin",
                               "session_binding": "synthetic-binding",
                               "session_version": 7}
            self.assertTrue(provider.revalidate_gateway(
                authorization_ref=tenant_gateway_grant.authorization_ref,
                context=gateway_context, policy=tenant_gateway, request_method="GET"))
            self.assertFalse(provider.revalidate_gateway(
                authorization_ref=tenant_gateway_grant.authorization_ref,
                context=gateway_context, policy=platform_gateway, request_method="GET"))
            platform_gateway_context = {**gateway_context,
                                        "resource_id": "platform_internal"}
            self.assertTrue(provider.revalidate_gateway(
                authorization_ref=platform_gateway_grant.authorization_ref,
                context=platform_gateway_context, policy=platform_gateway,
                request_method="GET"))
            self.assertTrue(port.revalidate(
                platform.authorization_ref, operation="accounting.read",
                resource_id="platform_internal", service_key=platform_policy.service_key,
                resource_type="financial-ledger"))
            self.assertTrue(port.revalidate(
                tenant_b.authorization_ref, operation="accounting.read",
                resource_id="tenant_books_b", service_key=tenant_policy.service_key,
                resource_type="financial-ledger"))
            self.assertFalse(port.revalidate(
                tenant.authorization_ref, operation="accounting.read",
                resource_id="tenant_books_a", service_key=platform_policy.service_key,
                resource_type="financial-ledger"))
            self.assertFalse(port.revalidate(
                platform.authorization_ref, operation="accounting.read",
                resource_id="platform_internal", service_key="accounting-manager.unknown",
                resource_type="financial-ledger"))
            self.assertEqual(authorization_calls[:4], [
                tenant_policy.service_key, tenant_policy.service_key,
                platform_policy.service_key, platform_policy.service_key])
            self.assertEqual(self.audit_events[-1][1]["service"],
                             platform_policy.service_key)

            service_live[platform_policy.service_key] = False
            self.assertFalse(port.revalidate(
                platform.authorization_ref, operation="accounting.read",
                resource_id="platform_internal", service_key=platform_policy.service_key,
                resource_type="financial-ledger"))
            self.assertEqual(self.audit_events[-1][1]["reason"], "service_inactive")

    def test_gateway_handoff_revalidation_does_not_confuse_control_post_with_upstream_method(self):
        from core.application_gateway import GatewayTargetPolicy

        policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db.example.test",),
            launch_origins=("https://core.example.test",),
            methods=("GET", "HEAD"), admin_operation="view")
        context = {
            "subject_id": "admin-1", "account_id": "acct-a",
            "resource_id": "db-a", "role": "superadmin",
        }
        with self.app.test_request_context("/dashboard/application-gateway/launch", method="POST"):
            self._admin_session()
            grant = self.provider.issue_gateway(
                context=context, policy=policy, operation="view",
                session_binding="synthetic-binding", session_version=7,
                request_method="POST")
        binding = {**context, "session_binding": "synthetic-binding",
                   "session_version": 7}
        self.assertTrue(self.provider.revalidate_gateway(
            authorization_ref=grant.authorization_ref, context=binding,
            policy=policy, request_method=None))
        self.assertTrue(self.provider.revalidate_gateway(
            authorization_ref=grant.authorization_ref, context=binding,
            policy=policy, request_method="GET"))
        self.assertFalse(self.provider.revalidate_gateway(
            authorization_ref=grant.authorization_ref, context=binding,
            policy=policy, request_method="POST"))

    def test_gateway_reauthorization_uses_active_admin_store_without_browser_session(self):
        from core.local_auth import _LocalAuthorization

        class Store:
            active = True

            def get_active_admin(self, subject):
                if self.active and subject == "admin-1":
                    return {"role": "superadmin", "session_version": 7}
                return None

        class IdentityService:
            def __init__(self):
                self.store = Store()

            def current_identity(self):
                return None  # mTLS Gateway request has no browser cookie.

        authorization = _LocalAuthorization(IdentityService())
        from core.contracts import AuthorizationRequest
        request_ = AuthorizationRequest(
            identity=Identity("admin-1", None, "superadmin", True),
            permission="admin:resources:authorize",
            client=ClientContext("acct-a", "acct-a"),
            resource_type="database", resource_id="db-a")
        self.assertTrue(authorization.authorize_admin_subject(
            "admin-1", 7, request_).allowed)
        self.assertFalse(authorization.authorize_admin_subject(
            "admin-1", 8, request_).allowed)
        authorization.identity_service.store.active = False
        self.assertFalse(authorization.authorize_admin_subject(
            "admin-1", 7, request_).allowed)


if __name__ == "__main__":
    unittest.main()
