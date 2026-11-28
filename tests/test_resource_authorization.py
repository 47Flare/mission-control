from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest

from flask import Flask, session

from core.contracts import ClientContext, Identity
from core.resource_authorization import (
    PluginResourceAuthorizationPolicy, ResourceAuthorizationDenied,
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
                      "admin": True}
        self.audit_events = []
        resource_owners = {"db-a": "acct-a", "db-b": "acct-b"}
        operations = {
            "view": ResourceOperationPolicy(
                "sql-manager:view", ("sql-manager:view",), ("POST",),
                gateway_methods=("GET", "HEAD"), max_ttl_seconds=120,
                gateway_targets=("sql-manager.database",)),
            "manage": ResourceOperationPolicy(
                "sql-manager:manage", ("sql-manager:manage",), ("POST",)),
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
                identity.role == "superadmin" and context.access_account_id in
                {"acct-a", "acct-b"}),
            admin_authorization_is_live=lambda **values: (
                self.state["admin"] is True
                and values["actor_id"] == "admin-1"
                and values["session_version"] == 7
                and values["account_id"] in {"acct-a", "acct-b"}
                and resource_owners.get(values["resource_id"]) == values["account_id"]),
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

    def test_live_state_exception_logs_safe_category_without_details(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            grant = self.port.authorize(
                account_id="acct-a", resource_type="database", resource_id="db-a",
                service_key="sql-manager.sql", operation="manage")

            def unavailable(_account):
                raise sqlite3.OperationalError("synthetic-secret-provider-detail")

            self.provider._account_context = unavailable
            with self.assertLogs("47flare.resource_authorization", level="WARNING") as logs:
                self.assertFalse(self.port.revalidate(
                    grant.authorization_ref, operation="manage", resource_id="db-a"))

            self.assertEqual(len(logs.output), 1)
            self.assertIn("stage=account_context", logs.output[0])
            self.assertIn("category=sqlite_error", logs.output[0])
            self.assertNotIn("synthetic-secret-provider-detail", logs.output[0])
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "authorization_state_unavailable")

    def test_revalidate_internal_exception_logs_safe_category_and_stays_denied(self):
        with self.app.test_request_context("/sql-manager/admin/databases", method="POST"):
            self._admin_session()
            self.provider._grant_row = lambda _reference: (_ for _ in ()).throw(
                ValueError("synthetic-secret-grant-detail"))
            with self.assertLogs("47flare.resource_authorization", level="WARNING") as logs:
                self.assertFalse(self.port.revalidate(
                    "R" * 48, operation="manage", resource_id="db-a"))
            self.assertEqual(len(logs.output), 1)
            self.assertIn("resource_authorization_revalidate_failed", logs.output[0])
            self.assertIn("stage=grant_lookup", logs.output[0])
            self.assertIn("category=state_shape_error", logs.output[0])
            self.assertNotIn("synthetic-secret-grant-detail", logs.output[0])
            self.assertEqual(self.audit_events[-1][1]["reason"],
                             "authorization_state_unavailable")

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
