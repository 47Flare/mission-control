import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from core.sftp_manager_host import (
    SftpHostConfigurationError,
    _validate_sftp_integration_approval,
    build_sftp_manager_bundle,
    load_sftp_host_configuration,
)


ACCOUNT = "acc_0ab5a4537ff940148326ba5f1cdaacb8"
HOSTING = "95afb93a4c8b4707b67e81ed835ac35c"
CONTAINER = "3f52a04449b84bf2a348adb7cb7d9f38"
FINGERPRINT = "SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4"


def payload():
    return {
        "format": 1,
        "agent_config": {
            "server_id": "sharedhost-demo6-dev",
            "hostings": {"demo6-dev": {"hosting_id": "demo6"}},
        },
        "bindings": [{
            "account_id": ACCOUNT,
            "hosting_id": HOSTING,
            "server_resource_id": CONTAINER,
            "agent_id": "sharedhost-demo6-dev",
            "agent_hosting_id": "demo6",
            "administrative_ref": "demo6-dev",
            "endpoint": "192.168.1.101",
            "port": 2222,
            "host_key_fingerprint": FINGERPRINT,
            "capabilities": ["sftp", "public_key_auth", "restricted_account"],
            "status": "active",
        }],
    }


class FakeResolver:
    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def resolve(self, hosting_id, server_resource_id, account_id):
        return {"hosting_id": hosting_id, "server_resource_id": server_resource_id,
                "account_id": account_id}


class FakeIdentity:
    def current_identity(self):
        return type("Identity", (), {"subject_id": "synthetic-admin"})()


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, fields))


class SftpManagerHostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.config_path = self.root / "sftp-manager-host.json"

    def tearDown(self):
        self.temp.cleanup()

    def write_config(self, value):
        self.config_path.write_text(json.dumps(value), encoding="utf-8")

    def test_missing_configuration_disables_integration(self):
        self.assertIsNone(load_sftp_host_configuration(self.root))

    def test_explicit_synthetic_binding_is_loaded(self):
        self.write_config(payload())
        result = load_sftp_host_configuration(self.root)
        self.assertEqual(result["bindings"][0]["account_id"], ACCOUNT)
        self.assertEqual(result["bindings"][0]["hosting_id"], HOSTING)
        self.assertEqual(result["bindings"][0]["server_resource_id"], CONTAINER)

    def test_unknown_fields_and_nonapproved_target_fail_closed(self):
        value = payload()
        value["bindings"][0]["password"] = "never-accepted"
        self.write_config(value)
        with self.assertRaises(SftpHostConfigurationError):
            load_sftp_host_configuration(self.root)

        value = payload()
        value["bindings"][0]["endpoint"] = "attacker.example"
        self.write_config(value)
        with self.assertRaises(SftpHostConfigurationError):
            load_sftp_host_configuration(self.root)

    def test_duplicate_registry_binding_fails_closed(self):
        value = payload()
        value["bindings"].append(dict(value["bindings"][0]))
        self.write_config(value)
        with self.assertRaises(SftpHostConfigurationError):
            load_sftp_host_configuration(self.root)

    def test_host_approval_requires_all_ports_scopes_and_provider_relations(self):
        relations = [
            {"id": "servers-manager.server.hosts_hosting"},
            {"id": "servers-manager.virtual_machine.hosts_hosting"},
            {"id": "servers-manager.container.hosts_hosting"},
        ]
        sftp_source = SimpleNamespace(
            manifest=SimpleNamespace(services=("sftp-manager", "sftp-manager.access")),
            port_keys=("sftp-manager", "core.account_context",
                       "core.account_directory", "core.service_entitlements"),
            resource_read_types=("sftp_access", "hosting", "server",
                                 "virtual_machine", "container"),
            resource_read_relations=tuple(item["id"] for item in relations))
        servers_source = SimpleNamespace(
            manifest=SimpleNamespace(resource_relations=tuple(relations)))
        _validate_sftp_integration_approval(sftp_source, servers_source)

        sftp_source.resource_read_relations = sftp_source.resource_read_relations[:-1]
        with self.assertRaisesRegex(SftpHostConfigurationError,
                                   "sftp_host_contract_approval_incomplete"):
            _validate_sftp_integration_approval(sftp_source, servers_source)

    def test_missing_sftp_service_entitlement_contract_fails_closed(self):
        sftp_source = SimpleNamespace(
            manifest=SimpleNamespace(services=("sftp-manager",)),
            port_keys=("sftp-manager", "core.account_context",
                       "core.account_directory", "core.service_entitlements"),
            resource_read_types=("sftp_access", "hosting", "server",
                                 "virtual_machine", "container"),
            resource_read_relations=("servers-manager.server.hosts_hosting",
                "servers-manager.virtual_machine.hosts_hosting",
                "servers-manager.container.hosts_hosting"))
        servers_source = SimpleNamespace(manifest=SimpleNamespace(
            resource_relations=({"id": "servers-manager.server.hosts_hosting"},
                {"id": "servers-manager.virtual_machine.hosts_hosting"},
                {"id": "servers-manager.container.hosts_hosting"})))
        with self.assertRaisesRegex(SftpHostConfigurationError,
                                   "sftp_host_contract_approval_incomplete"):
            _validate_sftp_integration_approval(sftp_source, servers_source)

    def test_bundle_uses_target_resolver_not_legacy_fixed_resolver(self):
        self.write_config(payload())
        audit = Audit()
        bundle = build_sftp_manager_bundle(
            self.root, resources=object(), identity=FakeIdentity(),
            client_context=lambda: None, account_context=lambda _account: None,
            audit=audit,
            demo_bundle_builder=lambda _account, _fingerprint: {
                "repository": object(), "agent": object(),
                "hosting_resolver": object(), "clock": None,
            },
            target_resolver_class=FakeResolver)
        self.assertNotIn("hosting_resolver", bundle)
        resolver = bundle["hosting_target_resolver"]
        self.assertIsInstance(resolver._resolver, FakeResolver)
        self.assertEqual(resolver.resolve(HOSTING, CONTAINER, ACCOUNT)["account_id"], ACCOUNT)
        self.assertEqual(audit.events[0][0], "sftp.host_target.resolve")
        self.assertTrue(audit.events[0][1]["allowed"])
        self.assertNotIn("endpoint", audit.events[0][1])
        self.assertNotIn("host_key_fingerprint", audit.events[0][1])

    def test_audit_failure_denies_target(self):
        self.write_config(payload())

        class BrokenAudit:
            def emit(self, *_args):
                raise RuntimeError("not logged")

        bundle = build_sftp_manager_bundle(
            self.root, resources=object(), identity=FakeIdentity(),
            client_context=lambda: None, account_context=lambda _account: None,
            audit=BrokenAudit(),
            demo_bundle_builder=lambda _account, _fingerprint: {
                "repository": object(), "agent": object(),
                "hosting_resolver": object(),
            },
            target_resolver_class=FakeResolver)
        self.assertIsNone(bundle["hosting_target_resolver"].resolve(
            HOSTING, CONTAINER, ACCOUNT))

    def test_denied_target_is_audited_without_operational_secrets(self):
        self.write_config(payload())
        audit = Audit()

        class DeniedResolver:
            def __init__(self, **_kwargs):
                pass

            def resolve(self, *_args):
                return None

        bundle = build_sftp_manager_bundle(
            self.root, resources=object(), identity=FakeIdentity(),
            client_context=lambda: None, account_context=lambda _account: None,
            audit=audit,
            demo_bundle_builder=lambda _account, _fingerprint: {
                "repository": object(), "agent": object(),
                "hosting_resolver": object(),
            },
            target_resolver_class=DeniedResolver)
        self.assertIsNone(bundle["hosting_target_resolver"].resolve(
            HOSTING, CONTAINER, ACCOUNT))
        event, fields = audit.events[0]
        self.assertEqual(event, "sftp.host_target.resolve")
        self.assertFalse(fields["allowed"])
        self.assertFalse({"endpoint", "host_key_fingerprint", "private_key"} & set(fields))


if __name__ == "__main__":
    unittest.main()
