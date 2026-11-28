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
    BACKUP_MANAGER_133_WHEEL_SHA256,
    _approved_backup_manager_133_contract_update,
)


def previous_manifest():
    return {
        "name": "backup-manager", "version": "1.3.2",
        "entrypoint": "backup_manager:create_plugin",
        "api_min": "1.1.0", "api_max": "1.1.0",
        "permissions": ["backup-manager:view", "backup-manager:create", "backup-manager:restore"],
        "services": ["backup-manager"], "dependencies": [],
        "configuration": [], "configuration_schema": [],
    }


def candidate_manifest():
    candidate = copy.deepcopy(previous_manifest())
    candidate["version"] = "1.3.3"
    candidate["resource_registry"] = {
        "version": 1,
        "types": [{"id": "backup_archive", "version": "1.0.0", "metadata": {}}],
        "relations": [],
    }
    return candidate


class BackupManager133ApprovalTests(unittest.TestCase):
    def test_exact_approved_archive_delta_and_customer_storage_port_pass(self):
        self.assertTrue(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
            {"port_keys": ["core.customer_storage"]},
            previous_manifest(), candidate_manifest()))

    def test_missing_port_or_wrong_wheel_hash_fails_closed(self):
        candidate = candidate_manifest()
        self.assertFalse(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
            {"port_keys": []}, previous_manifest(), candidate))
        self.assertFalse(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", "0" * 64,
            {"port_keys": ["core.customer_storage"]}, previous_manifest(), candidate))

    def test_unapproved_manifest_delta_or_predecessor_fails_closed(self):
        candidate = candidate_manifest()
        candidate["resource_registry"]["types"].append(
            {"id": "other", "version": "1.0.0", "metadata": {}})
        spec = {"port_keys": ["core.customer_storage"]}
        self.assertFalse(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
            spec, previous_manifest(), candidate))
        old = previous_manifest()
        old["version"] = "1.3.1"
        self.assertFalse(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
            spec, old, candidate_manifest()))


if __name__ == "__main__":
    unittest.main()
