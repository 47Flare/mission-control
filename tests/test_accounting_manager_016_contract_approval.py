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
    ACCOUNTING_MANAGER_016_REQUIRED_PORTS,
    ACCOUNTING_MANAGER_016_WHEEL_SHA256,
    _approved_accounting_manager_016_contract_update,
)


def previous_manifest():
    return {
        "name": "accounting-manager", "version": "0.1.4",
        "api_min": "1.1.0", "api_max": "1.1.0",
        "entrypoint": "accounting_manager:create_plugin", "dependencies": [],
        "features": [
            "operational-ledger", "manual-revenue-expenses",
            "partial-payment-allocation", "recurring-schedules",
            "management-reports", "host-owned-storage",
        ],
        "permissions": [
            "accounting:read", "accounting:manage",
            "accounting:payments_manage", "accounting:reports_read",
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
        "notification_events": [],
        "periodic_tasks": [{"id": "deliver-domain-events",
                             "interval_seconds": 60, "timeout_seconds": 30}],
    }


def candidate_manifest():
    candidate = copy.deepcopy(previous_manifest())
    candidate["version"] = "0.1.6"
    candidate["features"] = [
        "operational-ledger", "manual-revenue-expenses",
        "partial-payment-allocation", "customer-payment-reports",
        "payment-method-and-reference", "recurring-schedules",
        "management-reports", "host-owned-storage",
    ]
    candidate["permissions"].insert(3, "accounting:payment_report")
    candidate.pop("notification_events")
    return candidate


def approved_spec():
    return {"port_keys": sorted(ACCOUNTING_MANAGER_016_REQUIRED_PORTS)}


class AccountingManager016ApprovalTests(unittest.TestCase):
    def test_exact_permission_delta_and_required_ports_pass(self):
        self.assertTrue(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.6", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            approved_spec(), previous_manifest(), candidate_manifest()))

    def test_wrong_distribution_predecessor_version_or_hash_fails_closed(self):
        spec = approved_spec()
        candidate = candidate_manifest()
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "other-plugin", "0.1.6", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            spec, previous_manifest(), candidate))
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.5", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            spec, previous_manifest(), candidate))
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.6", "0" * 64,
            spec, previous_manifest(), candidate))
        previous = previous_manifest()
        previous["version"] = "0.1.5"
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.6", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            spec, previous, candidate))

    def test_extra_permission_service_registry_change_or_missing_port_fails(self):
        spec = approved_spec()
        previous = previous_manifest()
        changed = candidate_manifest()
        changed["permissions"].append("accounting:global")
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.6", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            spec, previous, changed))
        changed = candidate_manifest()
        changed["services"].append("other.service")
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.6", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            spec, previous, changed))
        changed = candidate_manifest()
        changed["resource_registry"]["types"].append(
            {"id": "other", "version": "1.0.0", "metadata": {}})
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.6", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            spec, previous, changed))
        spec["port_keys"].remove("core.resource_authorization")
        self.assertFalse(_approved_accounting_manager_016_contract_update(
            "accounting-manager", "0.1.6", ACCOUNTING_MANAGER_016_WHEEL_SHA256,
            spec, previous_manifest(), candidate_manifest()))


if __name__ == "__main__":
    unittest.main()
