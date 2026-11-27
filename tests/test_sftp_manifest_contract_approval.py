import copy
import sys
from types import ModuleType
import unittest

# The production executor uses Linux flock. The approval predicate below is
# pure; provide an import-only stub on Windows so its contract cases still run.
try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:
    sys.modules.setdefault("fcntl", ModuleType("fcntl"))

from dev.standalone_plugin_deploy import (
    SFTP_030_WHEEL_SHA256,
    _approved_sftp_030_contract_update,
)


PORTS = (
    "sftp-manager", "core.account_context", "core.account_directory",
    "core.service_entitlements",
)
TYPES = ("sftp_access", "hosting", "server", "virtual_machine", "container")
RELATIONS = (
    "servers-manager.server.hosts_hosting",
    "servers-manager.virtual_machine.hosts_hosting",
    "servers-manager.container.hosts_hosting",
)


def previous_manifest():
    return {
        "name": "sftp-manager",
        "version": "0.2.6",
        "entrypoint": "sftp_manager:create_plugin",
        "api_min": "1.1.0",
        "api_max": "1.1.0",
        "dependencies": [],
        "permissions": [
            "sftp-manager:view", "sftp-manager:create",
            "sftp-manager:replace-key", "sftp-manager:revoke",
            "sftp-manager:admin", "sftp-manager:agents",
        ],
        "features": ["sftp.access.manage"],
        "services": ["sftp-manager"],
        "navigation": [{
            "key": "sftp-manager.home", "path": "/sftp-manager/",
            "label": {"pt": "Acessos SFTP", "en": "SFTP Access"},
            "permission": "sftp-manager:view",
        }],
        "configuration": [
            "sftp-manager.dev_demo6_enabled",
            "sftp-manager.dev_demo6_account_id",
            "sftp-manager.dev_demo6_host_key_fingerprint",
        ],
        "configuration_schema": [{"key": "sftp-manager.dev_demo6_enabled"}],
        "resource_registry": {
            "version": 1,
            "types": [{
                "id": "sftp_access", "version": "1.0.0",
                "metadata": {
                    "label": "string", "username": "string",
                    "fingerprint": "string", "status": "string",
                    "hosting_id": "string",
                },
            }],
            "relations": [],
        },
    }


def approved_spec():
    return {
        "port_keys": list(PORTS),
        "resource_read_types": list(TYPES),
        "resource_read_relations": list(RELATIONS),
    }


def candidate_manifest():
    candidate = copy.deepcopy(previous_manifest())
    candidate["version"] = "0.3.0"
    candidate["services"].append("sftp-manager.access")
    candidate["resource_registry"]["relations"] = [{
        "id": "sftp-manager.access.on_hosting",
        "source_type": "sftp_access",
        "target_type": "hosting",
    }]
    return candidate


class SftpManifestContractApprovalTests(unittest.TestCase):
    def test_exact_owner_approved_delta_with_complete_host_scopes_passes(self):
        self.assertTrue(_approved_sftp_030_contract_update(
            "sftp-manager", "0.3.0", SFTP_030_WHEEL_SHA256,
            approved_spec(), previous_manifest(), candidate_manifest()))

    def test_permissions_or_extra_contract_changes_are_rejected(self):
        changed = candidate_manifest()
        changed["permissions"].append("sftp-manager:global")
        self.assertFalse(_approved_sftp_030_contract_update(
            "sftp-manager", "0.3.0", SFTP_030_WHEEL_SHA256,
            approved_spec(), previous_manifest(), changed))

    def test_wrong_wheel_digest_is_rejected(self):
        self.assertFalse(_approved_sftp_030_contract_update(
            "sftp-manager", "0.3.0", "0" * 64, approved_spec(),
            previous_manifest(), candidate_manifest()))

    def test_missing_host_scope_is_rejected(self):
        spec = approved_spec()
        spec["resource_read_relations"] = list(RELATIONS[:-1])
        self.assertFalse(_approved_sftp_030_contract_update(
            "sftp-manager", "0.3.0", SFTP_030_WHEEL_SHA256, spec,
            previous_manifest(), candidate_manifest()))

    def test_unapproved_plugin_or_predecessor_is_rejected(self):
        old = previous_manifest()
        old["version"] = "0.2.5"
        self.assertFalse(_approved_sftp_030_contract_update(
            "sftp-manager", "0.3.0", SFTP_030_WHEEL_SHA256,
            approved_spec(), old, candidate_manifest()))
        self.assertFalse(_approved_sftp_030_contract_update(
            "servers-manager", "0.3.0", SFTP_030_WHEEL_SHA256,
            approved_spec(), previous_manifest(), candidate_manifest()))


if __name__ == "__main__":
    unittest.main()
