"""Fail-closed compatibility checks for the current host action-context API.

Core 6be361d provides OAuth/action execution and confirmation, but does not
expose a host-minted ``assistant_action_context`` through PluginServices. These
tests intentionally prove that Maily cannot reach a provider write until that
contract is available; they do not manufacture a host grant in test code.
"""
import unittest
from types import SimpleNamespace

from flask import g
from core.plugins import _PluginServicesView
from maily.services import core_write_authorization as maily_auth
from test_maily_core_operations import CoreWriteTests


class MailyActionContextCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CoreWriteTests()
        self.fixture.setUp()
        self.__dict__.update(self.fixture.__dict__)

    def tearDown(self):
        self.fixture.tearDown()

    def test_current_core_plugin_services_do_not_forge_maily_action_context(self):
        """The unsupported Core contract stays closed before any provider call."""
        from core.contracts import ClientContext

        identity = SimpleNamespace(subject_id="synthetic-user", authenticated=True,
                                   role="client", account_id="account-lab")
        base_services = SimpleNamespace(
            identity=SimpleNamespace(current_identity=lambda: identity),
            client_context=lambda: ClientContext("account-lab", "account-lab", False),
            authorization=SimpleNamespace(authorize=lambda _request: None),
        )
        self.services.plugin_context = SimpleNamespace(
            services=_PluginServicesView(base_services, "maily", {}))

        with self.app.test_request_context():
            g.maily_services = self.services
            services, action_context = maily_auth._current_assistant_action_context()
            self.assertIsNotNone(services)
            self.assertIsNone(action_context)
            with self.assertRaises(maily_auth.WriteAuthorizationDenied) as raised:
                maily_auth.host_action_context(
                    "mailbox.quota", "opaque-synthetic-mailbox-ref",
                    ClientContext("account-lab", "account-lab", False))
            self.assertEqual(str(raised.exception),
                             "assistant_action_context_unavailable")

        self.provider.set_quota.assert_not_called()
        self.provider.create_account.assert_not_called()
        self.provider.delete_account.assert_not_called()


if __name__ == "__main__":
    unittest.main()
