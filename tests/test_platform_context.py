import unittest
from types import SimpleNamespace

from core.contracts import ClientContext, Identity
from core.platform_context import PlatformContextProvider


class _Identity:
    def __init__(self, value):
        self.value = value

    def current_identity(self):
        return self.value


class _Authorization:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.requests = []

    def authorize(self, request):
        self.requests.append(request)
        return SimpleNamespace(allowed=self.allowed)


class PlatformContextTests(unittest.TestCase):
    def setUp(self):
        self.account_id = "acc_platform_synthetic"
        self.identity = _Identity(Identity("superadmin-subject", None, "superadmin"))
        self.authorization = _Authorization()
        self.audit_events = []
        self.account_active = True
        self.has_memberships = False
        self.service_id = "svc_platform_internal"
        self.service_active = True
        self.provider = self._provider()
        self.scoped = self.provider.for_plugin(
            "accounting-manager",
            ("accounting-manager.platform-internal",),
            {"accounting-manager.platform-internal": self.account_id})

    def _provider(self):
        return PlatformContextProvider(
            bindings={"accounting-manager": {
                "accounting-manager.platform-internal": self.account_id}},
            identity=self.identity,
            authorization=self.authorization,
            account_is_active=lambda _account: self.account_active,
            account_has_memberships=lambda _account: self.has_memberships,
            service_id_resolver=lambda _account, _service, _plugin: self.service_id,
            service_is_active=lambda _account, _service_id, _plugin: self.service_active,
            audit=lambda event, fields: self.audit_events.append((event, dict(fields))))

    def test_superadmin_gets_only_host_bound_internal_context(self):
        context = self.scoped.resolve("accounting-manager.platform-internal")
        self.assertEqual(context, ClientContext(self.account_id, self.account_id, delegated=True))
        self.assertEqual(self.authorization.requests[0].permission, "admin:accounts:view")
        self.assertEqual(self.audit_events[-1][1]["result"], "allowed")
        self.assertNotIn(self.account_id, repr(self.audit_events))

    def test_client_identity_is_denied(self):
        self.identity.value = Identity("client-subject", self.account_id, "client")
        self.assertIsNone(self.scoped.resolve("accounting-manager.platform-internal"))
        self.assertEqual(self.audit_events[-1][1]["result"], "superadmin_required")

    def test_account_with_any_membership_is_denied(self):
        self.has_memberships = True
        self.assertIsNone(self.scoped.resolve("accounting-manager.platform-internal"))
        self.assertEqual(self.audit_events[-1][1]["result"], "account_not_isolated")

    def test_inactive_account_or_service_is_denied(self):
        self.account_active = False
        self.assertIsNone(self.scoped.resolve("accounting-manager.platform-internal"))
        self.assertEqual(self.audit_events[-1][1]["result"], "account_inactive")
        self.account_active = True
        self.service_active = False
        self.assertIsNone(self.scoped.resolve("accounting-manager.platform-internal"))
        self.assertEqual(self.audit_events[-1][1]["result"], "service_inactive")

    def test_admin_permission_and_service_association_are_required(self):
        self.authorization.allowed = False
        self.assertIsNone(self.scoped.resolve("accounting-manager.platform-internal"))
        self.assertEqual(self.audit_events[-1][1]["result"], "admin_permission_denied")
        self.authorization.allowed = True
        self.service_id = None
        self.assertIsNone(self.scoped.resolve("accounting-manager.platform-internal"))

    def test_browser_or_other_plugin_cannot_select_an_account_or_service(self):
        self.assertIsNone(self.scoped.resolve("accounting-manager.tenant-books"))
        with self.assertRaises(ValueError):
            self.provider.for_plugin("other-plugin",
                ("accounting-manager.platform-internal",),
                {"accounting-manager.platform-internal": self.account_id})
        with self.assertRaises(ValueError):
            self.provider.for_plugin("accounting-manager", (),
                {"accounting-manager.platform-internal": self.account_id})

    def test_authorization_backend_failure_is_fail_closed_and_sanitized(self):
        def fail(_request):
            raise RuntimeError("synthetic-secret-bearing-error")
        self.authorization.authorize = fail
        self.assertIsNone(self.scoped.resolve("accounting-manager.platform-internal"))
        self.assertEqual(self.audit_events[-1][1]["result"], "host_state_unavailable")
        self.assertNotIn(self.account_id, repr(self.audit_events))


if __name__ == "__main__":
    unittest.main()
