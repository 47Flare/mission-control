from __future__ import annotations

import copy
import sys
from types import ModuleType
import unittest

try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    sys.modules.setdefault("fcntl", ModuleType("fcntl"))

from dev.standalone_plugin_deploy import (
    ACCOUNTING_MANAGER_010_APPROVALS,
    ACCOUNTING_MANAGER_010_REQUIRED_PORTS,
    ACCOUNTING_MANAGER_010_REQUIRED_RESOURCE_TYPES,
    ACCOUNTING_MANAGER_010_WHEEL_SHA256,
    _approved_accounting_manager_010_notification_update,
    _notification_approvals_valid,
)


def previous_manifest():
    return {
        "name": "accounting-manager", "version": "0.1.7",
        "api_min": "1.1.0", "api_max": "1.1.0",
        "entrypoint": "accounting_manager:create_plugin", "dependencies": [],
        "features": [
            "operational-ledger", "manual-revenue-expenses",
            "partial-payment-allocation", "customer-payment-reports",
            "payment-method-and-reference", "recurring-schedules",
            "management-reports", "host-owned-storage",
        ],
        "permissions": [
            "accounting:read", "accounting:manage",
            "accounting:payments_manage", "accounting:payment_report",
            "accounting:reports_read",
        ],
        "services": ["accounting-manager.tenant-books",
                     "accounting-manager.platform-billing"],
        "resource_registry": {
            "version": 1,
            "types": [{"id": "financial-ledger", "version": "1.0.0",
                       "metadata": {"ledger_scope": "string"}}],
            "relations": [],
        },
        "navigation": [{
            "key": "accounting-manager.home", "path": "/dashboard/accounting",
            "label": {"pt": "Financeiro", "en": "Accounting"},
            "permission": "accounting:read",
        }],
        "configuration": [], "configuration_schema": [],
        "events": ["accounting-manager.revenue.recorded",
                   "accounting-manager.payment.received",
                   "accounting-manager.expense.recorded"],
        "periodic_tasks": [{"id": "deliver-domain-events",
                             "interval_seconds": 60, "timeout_seconds": 30}],
    }


def candidate_manifest():
    candidate = copy.deepcopy(previous_manifest())
    candidate["version"] = "0.1.10"
    candidate["events"].append("accounting-manager.billing.customer-notice")
    candidate["notification_events"] = [{
        "event": "accounting-manager.billing.customer-notice",
        "permission": "accounting:read",
        "service_key": "accounting-manager.platform-billing",
        "severity": "warning",
        "title": {
            "pt": "Aviso de renovação ou pagamento 47Flare",
            "en": "47Flare renewal or payment reminder",
        },
        "body_fields": ["message", "due_date", "days_delta"],
        "channels": ["in_app"],
        "suppression_field": "notifications_suppressed",
        "resource_field": "resource_id",
        "delivery_guard": "accounting.notice.eligibility",
        "resource_type": "financial-ledger",
        "admin_recipients": "none",
    }]
    return candidate


def approved_spec():
    return {
        "port_keys": sorted(ACCOUNTING_MANAGER_010_REQUIRED_PORTS),
        "resource_read_types": sorted(ACCOUNTING_MANAGER_010_REQUIRED_RESOURCE_TYPES),
        "notification_event_approvals": copy.deepcopy(ACCOUNTING_MANAGER_010_APPROVALS),
    }


class AccountingManager010ApprovalTests(unittest.TestCase):
    def test_exact_customer_in_app_guard_policy_is_approved(self):
        spec = approved_spec()
        previous = previous_manifest()
        candidate = candidate_manifest()
        self.assertTrue(_notification_approvals_valid(spec, candidate))
        self.assertTrue(_approved_accounting_manager_010_notification_update(
            "accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
            spec, previous, candidate))

    def test_wrong_version_plugin_predecessor_or_wheel_hash_fails_closed(self):
        spec, previous, candidate = approved_spec(), previous_manifest(), candidate_manifest()
        for plugin, version, digest, predecessor in (
            ("other-plugin", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256, previous),
            ("accounting-manager", "0.1.9", ACCOUNTING_MANAGER_010_WHEEL_SHA256, previous),
            ("accounting-manager", "0.1.10", "0" * 64, previous),
            ("accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
             {**previous, "version": "0.1.9"}),
        ):
            self.assertFalse(_approved_accounting_manager_010_notification_update(
                plugin, version, digest, spec, predecessor, candidate))

    def test_email_admin_audience_extra_event_or_manifest_change_is_rejected(self):
        spec, previous = approved_spec(), previous_manifest()
        changed = candidate_manifest()
        changed["notification_events"][0]["channels"] = ["in_app", "email"]
        self.assertFalse(_approved_accounting_manager_010_notification_update(
            "accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
            spec, previous, changed))

        changed = candidate_manifest()
        changed["notification_events"][0]["admin_recipients"] = "active_superadmins"
        self.assertFalse(_approved_accounting_manager_010_notification_update(
            "accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
            spec, previous, changed))

        changed = candidate_manifest()
        changed["events"].append("accounting-manager.billing.admin-alert")
        self.assertFalse(_approved_accounting_manager_010_notification_update(
            "accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
            spec, previous, changed))

    def test_missing_host_approval_port_or_registry_scope_is_rejected(self):
        candidate, previous = candidate_manifest(), previous_manifest()
        spec = approved_spec()
        spec["notification_event_approvals"] = {}
        self.assertFalse(_notification_approvals_valid(spec, candidate))
        self.assertFalse(_approved_accounting_manager_010_notification_update(
            "accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
            spec, previous, candidate))

        spec = approved_spec()
        spec["notification_event_approvals"]["unexpected.event"] = {
            "delivery_guard": "guard", "admin_recipients": "none",
            "resource_type": "financial-ledger",
        }
        self.assertFalse(_notification_approvals_valid(spec, candidate))

        spec = approved_spec()
        spec["port_keys"].remove("core.events")
        self.assertFalse(_approved_accounting_manager_010_notification_update(
            "accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
            spec, previous, candidate))

        spec = approved_spec()
        spec["resource_read_types"] = []
        self.assertFalse(_approved_accounting_manager_010_notification_update(
            "accounting-manager", "0.1.10", ACCOUNTING_MANAGER_010_WHEEL_SHA256,
            spec, previous, candidate))


if __name__ == "__main__":
    unittest.main()
