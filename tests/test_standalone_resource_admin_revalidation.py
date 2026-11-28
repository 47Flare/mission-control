from __future__ import annotations

import unittest
from types import SimpleNamespace

from flask import Flask

from core.account_context import SuperadminAccountContextResolver
from core.contracts import AuthorizationDecision, ClientContext
from core.resource_authorization import (
    PluginResourceAuthorizationPolicy, ResourceOperationPolicy,
)
from core.standalone import _standalone_resource_admin_authorization_live


class _SessionIdentity:
    def current_identity(self):
        # The mTLS API app deliberately has no Dashboard identity cookie.
        from flask import session
        return session.get("identity")


class _Authorization:
    def __init__(self):
        self.allowed = True
        self.requests = []

    def authorize(self, request):
        return AuthorizationDecision(True)

    def authorize_admin_subject(self, subject_id, session_version, request):
        self.requests.append((subject_id, session_version, request))
        return AuthorizationDecision(self.allowed)


class StandaloneResourceAdminRevalidationTests(unittest.TestCase):
    def setUp(self):
        self.authorization = _Authorization()
        self.active = True
        self.auth = SimpleNamespace(
            store=SimpleNamespace(get_active_admin=lambda subject: {
                "admin_id": subject, "role": "superadmin", "session_version": 12
            }),
            services=SimpleNamespace(authorization=self.authorization,
                                     identity=_SessionIdentity()))
        self.account_context = lambda account_id: (
            ClientContext(account_id, account_id, delegated=True)
            if self.active else None)
        self.policy = PluginResourceAuthorizationPolicy(
            "sql-manager", "sql-manager.sql", "database", {
                "view": ResourceOperationPolicy(
                    "sql-manager:view", ("sql-manager:view",), ("POST",))
            })

    def test_revalidation_constructs_identity_and_calls_admin_subject_with_exact_scope(self):
        app = Flask(__name__)  # no secret key: same session context as mTLS API
        resolver = SuperadminAccountContextResolver(
            self.auth.services.identity, self.authorization,
            lambda account_id: self.active)
        with app.test_request_context("/v1/authorize"):
            self.assertIsNone(resolver("account-a"))
            self.assertTrue(_standalone_resource_admin_authorization_live(
                auth=self.auth, account_context=self.account_context,
                actor_id="admin-1", session_version=12, account_id="account-a",
                plugin_policy=self.policy, operation_policy=None,
                resource_id="database-a"))

        self.assertEqual([r[2].permission for r in self.authorization.requests], [
            "admin:resources:authorize"])
        self.assertEqual(self.authorization.requests[0][2].resource_id, "database-a")
        self.assertEqual(self.authorization.requests[0][2].resource_type, "database")

    def test_revalidation_fails_closed_for_inactive_account_session_or_authorization(self):
        args = dict(auth=self.auth, account_context=self.account_context,
                    actor_id="admin-1", session_version=12, account_id="account-a",
                    plugin_policy=self.policy, operation_policy=None,
                    resource_id="database-a")
        self.active = False
        self.assertFalse(_standalone_resource_admin_authorization_live(**args))
        self.active = True
        self.assertFalse(_standalone_resource_admin_authorization_live(
            **{**args, "session_version": 11}))
        self.authorization.allowed = False
        self.assertFalse(_standalone_resource_admin_authorization_live(**args))
        self.assertEqual(len(self.authorization.requests), 1)


if __name__ == "__main__":
    unittest.main()
