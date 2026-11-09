"""Shared legacy authorization adapter contract tests."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from core.contracts import AuthorizationRequest, Identity
from core.legacy_adapters import LegacyAuthorization


class LegacyAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.authorization = LegacyAuthorization()

    def test_rejects_noncanonical_permission_even_for_superadmin(self):
        for permission in ("", "hosting:", ":view", "hosting:view:extra", None):
            with self.subTest(permission=permission):
                decision = self.authorization.authorize(AuthorizationRequest(
                    identity=Identity("admin", None, "superadmin"),
                    permission=permission,
                ))
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason, "invalid_permission")

    def test_superadmin_keeps_access_to_canonical_plugin_permissions(self):
        decision = self.authorization.authorize(AuthorizationRequest(
            identity=Identity("admin", None, "superadmin"),
            permission="third_party-plugin:run_2",
        ))
        self.assertTrue(decision.allowed)

    def test_client_account_permission_still_requires_live_user(self):
        request = AuthorizationRequest(
            identity=Identity("client-user", "account-1", "client"),
            permission="account:view",
        )
        with patch("clients.current_user", return_value={"id": "client-user"}):
            self.assertTrue(self.authorization.authorize(request).allowed)
        with patch("clients.current_user", side_effect=RuntimeError("fixture")):
            decision = self.authorization.authorize(request)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "legacy_authorization_unavailable")


if __name__ == "__main__":
    unittest.main()
