import unittest

from core.account_context import SuperadminAccountContextResolver
from core.contracts import (AuthorizationDecision, ClientContext, Identity)


class IdentityStub:
    def __init__(self, identity):
        self.identity = identity

    def current_identity(self):
        return self.identity


class AuthorizationStub:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.requests = []

    def authorize(self, request):
        self.requests.append(request)
        return AuthorizationDecision(self.allowed)


class SuperadminAccountContextTests(unittest.TestCase):
    def setUp(self):
        self.identity = Identity("synthetic-admin", None, "superadmin", True)
        self.identity_service = IdentityStub(self.identity)
        self.authorization = AuthorizationStub()
        self.active = {"account-a"}
        self.resolve = SuperadminAccountContextResolver(
            self.identity_service, self.authorization,
            lambda account_id: account_id in self.active)

    def test_resolves_only_active_accounts_for_current_superadmin(self):
        context = self.resolve("account-a")
        self.assertEqual(context, ClientContext("account-a", "account-a", True))
        request = self.authorization.requests[-1]
        self.assertEqual(request.identity, self.identity)
        self.assertEqual(request.permission, "admin:accounts:view")
        self.assertEqual(request.resource_id, "account-a")

    def test_inactive_account_and_denied_authorization_fail_closed(self):
        self.assertIsNone(self.resolve("account-missing"))
        self.authorization.allowed = False
        self.assertIsNone(self.resolve("account-a"))

    def test_client_or_missing_identity_cannot_resolve_other_account(self):
        self.identity_service.identity = Identity("synthetic-client", "account-a",
                                                  "client", True)
        self.assertIsNone(self.resolve("account-a"))
        self.identity_service.identity = None
        self.assertIsNone(self.resolve("account-a"))

    def test_invalid_ids_and_provider_errors_fail_closed(self):
        self.assertIsNone(self.resolve("../account-a"))
        failing = SuperadminAccountContextResolver(
            self.identity_service if self.identity_service.identity else IdentityStub(self.identity),
            self.authorization,
            lambda _account_id: (_ for _ in ()).throw(OSError("synthetic")))
        self.assertIsNone(failing("account-a"))


if __name__ == "__main__":
    unittest.main()
