"""Fail-closed tests for the proposed Core-owned handler kwarg contract.

No test fabricates a successful host lease. Until the Core implementation is
available, this module verifies that absent, mismatched and revoked contexts
are rejected before any Stalwart adapter mutation.
"""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from core.contracts import ClientContext
from maily.services.core_write_authorization import (
    WriteAuthorizationDenied, host_action_context,
)
from test_maily_core_operations import CoreWriteTests


class MailyActionContextCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CoreWriteTests()
        self.fixture.setUp()
        self.__dict__.update(self.fixture.__dict__)

    def tearDown(self):
        self.fixture.tearDown()

    def test_absent_context_fails_closed_before_any_provider_write(self):
        with self.assertRaises(WriteAuthorizationDenied) as raised:
            host_action_context(None, "mailbox.quota", "opaque-mailbox-ref",
                                ClientContext("account-lab", "account-lab", False))
        self.assertEqual(raised.exception.code, "assistant_action_context_unavailable")
        self.provider.set_quota.assert_not_called()
        self.provider.suspend_account.assert_not_called()
        self.provider.delete_account.assert_not_called()

    def test_mismatched_metadata_fails_before_revalidation(self):
        require_current = Mock()
        lease = SimpleNamespace(
            plugin_id="maily", action_id="maily.mailbox.quota",
            action_version="1.0.0", capability="email:manage",
            resource_type="maily.mailbox", resource_id="mailbox-ref-a",
            client=ClientContext("account-a", "account-a", False),
            service_id="service-a", require_current=require_current)
        with self.assertRaises(WriteAuthorizationDenied) as raised:
            host_action_context(lease, "mailbox.quota", "mailbox-ref-b",
                                lease.client)
        self.assertEqual(raised.exception.code, "assistant_action_context_denied")
        require_current.assert_not_called()
        self.provider.set_quota.assert_not_called()

    def test_host_lease_revocation_is_fail_closed(self):
        require_current = Mock(side_effect=PermissionError("revoked"))
        client = ClientContext("account-a", "account-a", False)
        lease = SimpleNamespace(
            plugin_id="maily", action_id="maily.mailbox.quota",
            action_version="1.0.0", capability="email:manage",
            resource_type="maily.mailbox", resource_id="mailbox-ref-a",
            client=client, service_id="service-a", require_current=require_current)
        with self.assertRaises(WriteAuthorizationDenied) as raised:
            host_action_context(lease, "mailbox.quota", "mailbox-ref-a", client,
                                service_id="service-a")
        self.assertEqual(raised.exception.code, "assistant_action_context_denied")
        require_current.assert_called_once_with()
        self.provider.set_quota.assert_not_called()
        self.provider.suspend_account.assert_not_called()
        self.provider.delete_account.assert_not_called()


if __name__ == "__main__":
    unittest.main()
