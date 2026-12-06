import unittest

from accounting_manager.plugin import (
    _NOTICE_EVENT_SPECS,
    _register_notice_delivery_guards,
)


class _GuardContext:
    def __init__(self, *, error=None):
        self.error = error
        self.registered = {}

    def register_notification_delivery_guard(self, event_type, handler):
        if self.error is not None:
            raise self.error
        self.registered[event_type] = handler


class NotificationGuardContractTests(unittest.TestCase):
    def test_missing_core_guard_api_fails_closed(self):
        with self.assertRaisesRegex(
                RuntimeError, "notification_delivery_guard_api_unavailable"):
            _register_notice_delivery_guards(object(), lambda _event: True)

    def test_registers_every_declared_notice_guard(self):
        context = _GuardContext()
        handler = lambda _event: True
        _register_notice_delivery_guards(context, handler)
        self.assertEqual(set(context.registered), set(_NOTICE_EVENT_SPECS))
        self.assertTrue(all(value is handler for value in context.registered.values()))

    def test_host_pending_approval_is_allowed_but_other_errors_propagate(self):
        pending = _GuardContext(error=ValueError(
            "notification_delivery_guard_not_approved"))
        _register_notice_delivery_guards(pending, lambda _event: True)
        invalid = _GuardContext(error=ValueError("notification_guard_invalid"))
        with self.assertRaisesRegex(ValueError, "notification_guard_invalid"):
            _register_notice_delivery_guards(invalid, lambda _event: True)


if __name__ == "__main__":
    unittest.main()
