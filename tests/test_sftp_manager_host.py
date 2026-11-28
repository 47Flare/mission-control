import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from core.sftp_manager_host import (
    SftpHostConfigurationError,
    _ConfiguredAgentTargetResolver,
    _validate_sftp_integration_approval,
    build_sftp_manager_bundle,
    load_sftp_host_configuration,
    _ProfileRepositoryRouter,
    _profile_repository_path,
)


ACCOUNT = "acc_0ab5a4537ff940148326ba5f1cdaacb8"
HOSTING = "95afb93a4c8b4707b67e81ed835ac35c"
CONTAINER = "3f52a04449b84bf2a348adb7cb7d9f38"
FINGERPRINT = "SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4"
AGENT_B = "sftp-lab-b"
PROFILE_B = "lab-b"
HOSTING_B = "hosting-lab-b"
CONTAINER_B = "container-lab-b"
ACCOUNT_B = "account-lab-b"
ENDPOINT_B = "192.168.1.102"
CONTROL_B = "https://10.50.0.102:9443"
FINGERPRINT_B = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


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


def multi_payload():
    legacy = payload()["bindings"][0]
    second = {
        "account_id": ACCOUNT_B,
        "hosting_id": HOSTING_B,
        "server_resource_id": CONTAINER_B,
        "agent_id": AGENT_B,
        "agent_hosting_id": "isolated-b",
        "administrative_ref": PROFILE_B,
        "endpoint": ENDPOINT_B,
        "port": 2223,
        "host_key_fingerprint": FINGERPRINT_B,
        "capabilities": ["sftp", "public_key_auth", "restricted_account"],
        "status": "active",
    }
    return {
        "format": 2,
        "agent_config": {"agents": {
            "sharedhost-demo6-dev": {
                "control_endpoint": "https://10.50.0.101:9443",
                "profiles": {"demo6-dev": {
                    "hosting_id": "demo6",
                    "registry_server_ids": [CONTAINER],
                    "registry_hosting_ids": [HOSTING],
                    "endpoint": "192.168.1.101",
                    "port": 2222,
                    "host_key_fingerprint": FINGERPRINT,
                    "capabilities": ["sftp", "public_key_auth", "restricted_account"],
                }},
            },
            AGENT_B: {
                "control_endpoint": CONTROL_B,
                "profiles": {PROFILE_B: {
                    "hosting_id": "isolated-b",
                    "registry_server_ids": [CONTAINER_B],
                    "registry_hosting_ids": [HOSTING_B],
                    "endpoint": ENDPOINT_B,
                    "port": 2223,
                    "host_key_fingerprint": FINGERPRINT_B,
                    "capabilities": ["sftp", "public_key_auth", "restricted_account"],
                    "repository_id": "lab-b",
                }},
            },
        }},
        "bindings": [legacy, second],
    }


def legacy_multi_profile_payload():
    value = payload()
    value["agent_config"]["hostings"][PROFILE_B] = {
        "hosting_id": "isolated-b",
    }
    value["bindings"].append({
        "account_id": ACCOUNT_B,
        "hosting_id": HOSTING_B,
        "server_resource_id": CONTAINER_B,
        "agent_id": "sharedhost-demo6-dev",
        "agent_hosting_id": "isolated-b",
        "administrative_ref": PROFILE_B,
        "endpoint": "192.168.1.101",
        "port": 2222,
        "host_key_fingerprint": FINGERPRINT,
        "capabilities": ["sftp", "public_key_auth", "restricted_account"],
        "status": "active",
    })
    return value


class FakeAgent:
    def __init__(self):
        self.endpoints = {"legacy": "https://unused.invalid"}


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
        self.assertEqual(tuple(result["agent_config"]["agents"]),
                         ("sharedhost-demo6-dev",))

    def test_two_agents_and_profiles_are_explicitly_allowed(self):
        value = multi_payload()
        self.write_config(value)
        result = load_sftp_host_configuration(self.root)
        self.assertEqual(set(result["agent_config"]["agents"]),
                         {"sharedhost-demo6-dev", AGENT_B})
        self.assertEqual(len(result["bindings"]), 2)

    def test_legacy_hostings_accept_two_explicit_profiles_and_preserve_demo6(self):
        self.write_config(legacy_multi_profile_payload())
        result = load_sftp_host_configuration(self.root)
        profiles = result["agent_config"]["agents"]["sharedhost-demo6-dev"]["profiles"]
        self.assertEqual(set(profiles), {"demo6-dev", PROFILE_B})
        self.assertEqual(profiles["demo6-dev"]["hosting_id"], "demo6")
        self.assertEqual(profiles["demo6-dev"]["registry_account_ids"], [ACCOUNT])
        self.assertEqual(profiles[PROFILE_B]["hosting_id"], "isolated-b")
        self.assertEqual(profiles[PROFILE_B]["registry_account_ids"], [ACCOUNT_B])
        self.assertEqual(profiles[PROFILE_B]["registry_hosting_ids"], [HOSTING_B])
        self.assertEqual(profiles[PROFILE_B]["registry_server_ids"], [CONTAINER_B])
        self.assertEqual(len(result["bindings"]), 2)

    def test_legacy_hostings_reject_unknown_or_ambiguous_profile_bindings(self):
        mutations = (
            lambda value: value["bindings"][1].update(
                administrative_ref="not-authorized"),
            lambda value: value["bindings"][1].update(
                agent_hosting_id="not-authorized"),
            lambda value: value["agent_config"]["hostings"].update(
                {"bad ref": {"hosting_id": "other"}}),
            lambda value: value["agent_config"]["hostings"].update(
                {"another-ref": {"hosting_id": "isolated-b"}}),
            lambda value: value["agent_config"]["hostings"][PROFILE_B].update(
                {"endpoint": "192.168.1.102"}),
        )
        for mutate in mutations:
            value = legacy_multi_profile_payload()
            mutate(value)
            self.write_config(value)
            with self.assertRaises(SftpHostConfigurationError):
                load_sftp_host_configuration(self.root)

    def test_legacy_multi_profile_resolver_scopes_account_and_registry_tuple(self):
        self.write_config(legacy_multi_profile_payload())

        class RegistryRelationResolver(FakeResolver):
            def resolve(self, hosting_id, server_resource_id, account_id):
                binding, = self.kwargs["bindings"]
                requested = (account_id, hosting_id, server_resource_id)
                configured = (binding["account_id"], binding["hosting_id"],
                              binding["server_resource_id"])
                registry_relations = {
                    (ACCOUNT, HOSTING, CONTAINER),
                    (ACCOUNT_B, HOSTING_B, CONTAINER_B),
                }
                if configured != requested or requested not in registry_relations:
                    return None
                return {"account_id": account_id, "hosting_id": hosting_id,
                        "server_resource_id": server_resource_id}

        bundle = build_sftp_manager_bundle(
            self.root, resources=object(), identity=FakeIdentity(),
            client_context=lambda: None, account_context=lambda _account: None,
            audit=Audit(),
            demo_bundle_builder=lambda _account, _fingerprint: {
                "repository": object(), "agent": FakeAgent(),
                "hosting_resolver": object(),
            },
            target_resolver_class=RegistryRelationResolver)
        resolver = bundle["hosting_target_resolver"]._resolver
        self.assertEqual(resolver.resolve(HOSTING, CONTAINER, ACCOUNT)["account_id"],
                         ACCOUNT)
        self.assertEqual(resolver.resolve(HOSTING_B, CONTAINER_B, ACCOUNT_B)["account_id"],
                         ACCOUNT_B)
        self.assertIsNone(resolver.resolve(HOSTING_B, CONTAINER_B, ACCOUNT))
        self.assertIsNone(resolver.resolve(HOSTING, CONTAINER_B, ACCOUNT_B))

        invalid = legacy_multi_profile_payload()
        invalid["bindings"][1]["account_id"] = ACCOUNT
        self.write_config(invalid)
        invalid_bundle = build_sftp_manager_bundle(
            self.root, resources=object(), identity=FakeIdentity(),
            client_context=lambda: None, account_context=lambda _account: None,
            audit=Audit(),
            demo_bundle_builder=lambda _account, _fingerprint: {
                "repository": object(), "agent": FakeAgent(),
                "hosting_resolver": object(),
            },
            target_resolver_class=RegistryRelationResolver)
        invalid_resolver = invalid_bundle["hosting_target_resolver"]._resolver
        self.assertIsNone(invalid_resolver.resolve(HOSTING_B, CONTAINER_B, ACCOUNT))

    def test_unknown_agent_profile_and_registry_identity_are_rejected(self):
        for mutate in (
            lambda value: value["bindings"][1].update(agent_id="unknown-agent"),
            lambda value: value["bindings"][1].update(administrative_ref="unknown-profile"),
            lambda value: value["bindings"][1].update(agent_id=["not-a-string"]),
            lambda value: value["bindings"][1].update(
                administrative_ref=["not-a-string"]),
            lambda value: value["bindings"][1].update(server_resource_id="other-server"),
            lambda value: value["bindings"][1].update(hosting_id="other-hosting"),
            lambda value: value["bindings"][1].update(agent_hosting_id="other-profile"),
            lambda value: value["bindings"][1].update(endpoint="203.0.113.1"),
            lambda value: value["bindings"][1].update(port=22),
        ):
            value = multi_payload()
            mutate(value)
            self.write_config(value)
            with self.assertRaises(SftpHostConfigurationError):
                load_sftp_host_configuration(self.root)

    def test_invalid_control_endpoint_and_capabilities_fail_closed(self):
        for endpoint in ("http://10.50.0.2:9443", "https://example.com:9443",
                         "https://10.50.0.2:9443/path", "https://user@10.50.0.2:9443"):
            value = multi_payload()
            value["agent_config"]["agents"][AGENT_B]["control_endpoint"] = endpoint
            self.write_config(value)
            with self.assertRaises(SftpHostConfigurationError):
                load_sftp_host_configuration(self.root)
        value = multi_payload()
        value["agent_config"]["agents"][AGENT_B]["profiles"][PROFILE_B]["capabilities"] = [{"x": 1}]
        self.write_config(value)
        with self.assertRaises(SftpHostConfigurationError):
            load_sftp_host_configuration(self.root)

    def test_resolver_exposes_only_exact_agent_binding_to_registry_resolver(self):
        self.write_config(multi_payload())
        repository_root = self.root / "repositories"
        repository_root.mkdir()
        (repository_root / "lab-b.sqlite3").touch()
        class CapturingResolver(FakeResolver):
            def resolve(self, hosting_id, server_resource_id, account_id):
                return {"agent": self.kwargs["agent_config"]["server_id"],
                        "binding": self.kwargs["bindings"][0],
                        "account": account_id}

        with patch("core.sftp_manager_host._SFTP_PROFILE_STORAGE_ROOT",
                   repository_root):
            bundle = build_sftp_manager_bundle(
                self.root, resources=object(), identity=FakeIdentity(),
                client_context=lambda: None, account_context=lambda _account: None,
                audit=Audit(),
                demo_bundle_builder=lambda _account, _fingerprint: {
                    "repository": object(), "agent": FakeAgent(),
                    "hosting_resolver": object(),
                },
                target_resolver_class=CapturingResolver,
                repository_class=lambda path: ("repository", path.name))
        agent = bundle["agent"]
        self.assertEqual(agent.endpoints, {
            "sharedhost-demo6-dev": "https://10.50.0.101:9443",
            AGENT_B: CONTROL_B,
        })
        resolver = bundle["hosting_target_resolver"]._resolver
        allowed = resolver.resolve(HOSTING_B, CONTAINER_B, ACCOUNT_B)
        self.assertEqual(allowed["agent"], AGENT_B)
        self.assertEqual(allowed["binding"]["administrative_ref"], PROFILE_B)
        self.assertIsNone(resolver.resolve(HOSTING_B, CONTAINER, ACCOUNT_B))
        self.assertIsNone(resolver.resolve(HOSTING_B, CONTAINER_B, ACCOUNT))
        router = bundle["repository"]
        self.assertEqual(router._repositories_by_scope[(ACCOUNT_B, HOSTING_B)],
                         ("repository", "lab-b.sqlite3"))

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
                "repository": object(), "agent": FakeAgent(),
                "hosting_resolver": object(), "clock": None,
            },
            target_resolver_class=FakeResolver)
        self.assertNotIn("hosting_resolver", bundle)
        resolver = bundle["hosting_target_resolver"]
        self.assertIsInstance(resolver._resolver, _ConfiguredAgentTargetResolver)
        self.assertIs(resolver._resolver._target_resolver_class, FakeResolver)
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
                "repository": object(), "agent": FakeAgent(),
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
                "repository": object(), "agent": FakeAgent(),
                "hosting_resolver": object(),
            },
            target_resolver_class=DeniedResolver)
        self.assertIsNone(bundle["hosting_target_resolver"].resolve(
            HOSTING, CONTAINER, ACCOUNT))
        event, fields = audit.events[0]
        self.assertEqual(event, "sftp.host_target.resolve")
        self.assertFalse(fields["allowed"])
        self.assertFalse({"endpoint", "host_key_fingerprint", "private_key"} & set(fields))

    def test_v2_profiles_require_unique_host_owned_repository_ids(self):
        value = multi_payload()
        self.write_config(value)
        result = load_sftp_host_configuration(self.root)
        profiles = result["agent_config"]["agents"]
        self.assertEqual(profiles[AGENT_B]["profiles"][PROFILE_B]["repository_id"],
                         "lab-b")

        value = multi_payload()
        del value["agent_config"]["agents"][AGENT_B]["profiles"][PROFILE_B][
            "repository_id"]
        self.write_config(value)
        with self.assertRaisesRegex(SftpHostConfigurationError,
                                   "sftp_host_repository_id_invalid"):
            load_sftp_host_configuration(self.root)

        value = multi_payload()
        value["agent_config"]["agents"][AGENT_B]["profiles"][PROFILE_B][
            "repository_id"] = "../outside"
        self.write_config(value)
        with self.assertRaisesRegex(SftpHostConfigurationError,
                                   "sftp_host_repository_id_invalid"):
            load_sftp_host_configuration(self.root)

        value = multi_payload()
        value["agent_config"]["agents"][AGENT_B]["profiles"][PROFILE_B][
            "repository_id"] = "demo6"
        self.write_config(value)
        with self.assertRaisesRegex(SftpHostConfigurationError,
                                   "sftp_host_repository_binding_ambiguous"):
            load_sftp_host_configuration(self.root)

    def test_profile_repository_path_is_fixed_and_rejects_paths(self):
        root = self.root / "repositories"
        root.mkdir()
        database = root / "lab-a.sqlite3"
        database.touch()
        with patch("core.sftp_manager_host._SFTP_PROFILE_STORAGE_ROOT", root):
            self.assertEqual(_profile_repository_path("lab-a"), database)
            for invalid in ("../lab-a", "C:\\outside", "demo6", ""):
                with self.assertRaises(SftpHostConfigurationError):
                    _profile_repository_path(invalid)
            link = root / "lab-link.sqlite3"
            try:
                link.symlink_to(database)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not available in this environment")
            with self.assertRaisesRegex(SftpHostConfigurationError,
                                       "sftp_host_repository_unavailable"):
                _profile_repository_path("lab-link")

    def test_repository_router_scopes_create_and_list_and_dispatches_by_access_id(self):
        class Repo:
            def __init__(self, name):
                self.name = name
                self.calls = []
                self.accesses = {}

            def list_accesses(self, client, hosting, *args, **kwargs):
                self.calls.append(("list", client, hosting))
                return (self.name,)

            def begin_create(self, access, *args, **kwargs):
                self.calls.append(("create", access.client_id, access.hosting_id))
                self.accesses[access.access_id] = access
                return access

            def get_access(self, access_id):
                return self.accesses.get(access_id)

            def begin_revoke(self, access_id, operation_id):
                self.calls.append(("revoke", access_id, operation_id))
                return self.accesses[access_id]

            def finish_create(self, access_id, result):
                self.calls.append(("finish_create", access_id, result))
                return self.accesses[access_id]

        repo_a, repo_b = Repo("A"), Repo("B")
        router = _ProfileRepositoryRouter({
            (ACCOUNT, HOSTING): repo_a,
            (ACCOUNT_B, HOSTING_B): repo_b,
        })
        self.assertEqual(router.list_accesses(ACCOUNT, HOSTING), ("A",))
        self.assertEqual(router.list_accesses(ACCOUNT_B, HOSTING_B), ("B",))
        self.assertEqual(router.list_accesses(ACCOUNT, HOSTING_B), ())
        with self.assertRaises(RuntimeError):
            router.begin_create(SimpleNamespace(client_id=ACCOUNT,
                hosting_id="foreign-hosting"), "operation")
        access = SimpleNamespace(client_id=ACCOUNT_B, hosting_id=HOSTING_B,
                                 access_id="opaque-access-id")
        router.begin_create(access, "operation")
        self.assertEqual(repo_b.calls[-1], ("create", ACCOUNT_B, HOSTING_B))
        self.assertEqual(router.get_access("opaque-access-id"), access)
        result = SimpleNamespace(username="synthetic-user")
        router.finish_create("opaque-access-id", result)
        self.assertEqual(repo_b.calls[-1],
                         ("finish_create", "opaque-access-id", result))
        router.begin_revoke("opaque-access-id", "revoke-operation")
        self.assertEqual(repo_b.calls[-1],
                         ("revoke", "opaque-access-id", "revoke-operation"))
        self.assertEqual(repo_a.calls, [("list", ACCOUNT, HOSTING)])

    def test_repository_router_finish_create_requires_one_matching_access(self):
        class Repo:
            def __init__(self, access_id=None):
                self.access = (SimpleNamespace(access_id=access_id)
                               if access_id else None)
                self.calls = []

            def get_access(self, access_id):
                return self.access if self.access and self.access.access_id == access_id else None

            def finish_create(self, access_id, result):
                self.calls.append((access_id, result))
                return "finished"

        result = SimpleNamespace(username="synthetic-user")
        repo_a = Repo("opaque-access-id")
        repo_b = Repo()
        router = _ProfileRepositoryRouter({
            (ACCOUNT, HOSTING): repo_a,
            (ACCOUNT_B, HOSTING_B): repo_b,
        })
        self.assertEqual(router.finish_create("opaque-access-id", result), "finished")
        self.assertEqual(repo_a.calls, [("opaque-access-id", result)])
        self.assertEqual(repo_b.calls, [])
        with self.assertRaisesRegex(RuntimeError, "ambiguous or unavailable"):
            router.finish_create("missing-access-id", result)
        self.assertEqual(repo_a.calls, [("opaque-access-id", result)])
        self.assertEqual(repo_b.calls, [])

        repo_b.access = SimpleNamespace(access_id="opaque-access-id")
        with self.assertRaisesRegex(RuntimeError, "ambiguous or unavailable"):
            router.finish_create("opaque-access-id", result)
        self.assertEqual(repo_a.calls, [("opaque-access-id", result)])
        self.assertEqual(repo_b.calls, [])


if __name__ == "__main__":
    unittest.main()
