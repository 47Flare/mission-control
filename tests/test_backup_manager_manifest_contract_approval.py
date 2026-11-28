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
        "name": "backup-manager",
        "version": "1.3.2",
        "entrypoint": "backup_manager:create_plugin",
        "api_min": "1.1.0",
        "api_max": "1.1.0",
        "dependencies": [],
        "features": ["backup-manager.client", "backup-manager.executor"],
        "permissions": ["backup:view", "backup:manage"],
        "services": ["backup-manager.archives"],
        "navigation": [{"key": "backup.client",
                         "path": "/dashboard/client/backups",
                         "label": {"pt": "Backups", "en": "Backups"},
                         "permission": "backup:view", "roles": ["client"]}],
        "configuration": ["backup-manager.executor_map"],
        "configuration_schema": [{"key": "backup-manager.executor_map",
                                   "type": "string", "secret": True}],
        "periodic_tasks": [{"id": "backup.cleanup", "interval_seconds": 60,
                             "timeout_seconds": 30}],
    }


def candidate_manifest():
    candidate = copy.deepcopy(previous_manifest())
    candidate["version"] = "1.3.3"
    candidate["resource_registry"] = {
        "version": 1,
        "types": [{"id": "backup_archive", "version": "1.0.0",
                   "metadata": {}}],
        "relations": [],
    }
    return candidate


def approved_spec():
    return {"port_keys": ["core.customer_storage"]}


class BackupManagerManifestContractApprovalTests(unittest.TestCase):
    def test_exact_backup_archive_delta_requires_customer_storage_port(self):
        self.assertTrue(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
            approved_spec(), previous_manifest(), candidate_manifest()))

    def test_candidate_contract_changes_are_rejected(self):
        changed = candidate_manifest()
        changed["permissions"].append("backup:global")
        self.assertFalse(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
            approved_spec(), previous_manifest(), changed))

        changed = candidate_manifest()
        changed["resource_registry"]["types"][0]["id"] = "database"
        self.assertFalse(_approved_backup_manager_133_contract_update(
            "backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
            approved_spec(), previous_manifest(), changed))

    def test_wrong_artifact_plugin_predecessor_or_port_is_rejected(self):
        cases = [
            ("backup-manager", "1.3.3", "0" * 64,
             approved_spec(), previous_manifest()),
            ("servers-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
             approved_spec(), previous_manifest()),
            ("backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
             {"port_keys": []}, previous_manifest()),
            ("backup-manager", "1.3.3", BACKUP_MANAGER_133_WHEEL_SHA256,
             approved_spec(), {**previous_manifest(), "version": "1.3.1"}),
        ]
        for plugin, version, sha256, spec, previous in cases:
            with self.subTest(plugin=plugin, sha256=sha256[:8],
                              port_keys=spec["port_keys"]):
                self.assertFalse(_approved_backup_manager_133_contract_update(
                    plugin, version, sha256, spec, previous,
                    candidate_manifest()))


if __name__ == "__main__":
    unittest.main()
