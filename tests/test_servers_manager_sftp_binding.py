from types import SimpleNamespace
import unittest

from servers_manager.sftp_binding import RegistryValidatedSftpTargetResolver


def resource(resource_id, resource_type, account_id, status="active"):
    return SimpleNamespace(id=resource_id, type=resource_type,
                           account_id=account_id, status=status)


class RegistryView:
    def __init__(self):
        self.items = {}
        self.links = {}
        self.calls = []

    def get(self, resource_id, *, permission, context=None):
        account_id = getattr(context, "access_account_id", None) or "account-1"
        self.calls.append(("get", resource_id, permission, account_id,
                           context is not None))
        item = self.items.get(resource_id)
        return item if item and item.account_id == account_id else None

    def related(self, resource_id, relation_type, *, permission, context=None):
        account_id = getattr(context, "access_account_id", None) or "account-1"
        self.calls.append(("related", resource_id, relation_type, permission,
                           account_id, context is not None))
        return tuple(item for item in self.links.get((resource_id, relation_type), ())
                     if item.account_id == account_id)


class SftpBindingTests(unittest.TestCase):
    def setUp(self):
        self.resources = RegistryView()
        self.resources.items.update({
            "hosting-1": resource("hosting-1", "hosting", "account-1"),
            "server-1": resource("server-1", "server", "account-1"),
            "hosting-2": resource("hosting-2", "hosting", "account-2"),
            "server-2": resource("server-2", "server", "account-2"),
        })
        self.resources.links["server-1", "servers-manager.server.hosts_hosting"] = [
            self.resources.items["hosting-1"]]
        self.resources.links["server-2", "servers-manager.server.hosts_hosting"] = [
            self.resources.items["hosting-2"]]
        self.identity = SimpleNamespace(current_identity=lambda: SimpleNamespace(
            authenticated=True, role="user", subject_id="user-1"))
        self.client_context = lambda: SimpleNamespace(access_account_id="account-1")
        self.account_context = lambda account_id: (SimpleNamespace(
            access_account_id=account_id) if account_id in {"account-1", "account-2"} else None)
        self.agent_config = {
            "server_id": "agent-sharedhost",
            "hostings": {
                "demo6-dev": {"hosting_id": "demo6"},
                "site-b": {"hosting_id": "site-b-agent"},
            },
        }
        self.binding1 = {
            "account_id": "account-1", "hosting_id": "hosting-1",
            "server_resource_id": "server-1", "agent_id": "agent-sharedhost",
            "agent_hosting_id": "demo6", "administrative_ref": "demo6-dev",
            "endpoint": "192.0.2.10", "port": 2222,
            "host_key_fingerprint": "SHA256:" + "A" * 43,
            "capabilities": ["sftp", "public_key_auth", "restricted_account"],
            "status": "active",
        }
        self.binding2 = {**self.binding1, "account_id": "account-2",
            "hosting_id": "hosting-2", "server_resource_id": "server-2",
            "agent_hosting_id": "site-b-agent", "administrative_ref": "site-b"}

    def resolver(self, *, bindings=None):
        return RegistryValidatedSftpTargetResolver(resources=self.resources,
            identity=self.identity, client_context=self.client_context,
            account_context=self.account_context, agent_config=self.agent_config,
            bindings=bindings if bindings is not None else (self.binding1, self.binding2))

    def test_resolves_binding_after_registry_relation_validation(self):
        target = self.resolver().resolve("hosting-1", "server-1", "account-1")
        self.assertEqual(target, {
            "management_state": "ready", "account_id": "account-1",
            "hosting_id": "hosting-1", "server_resource_id": "server-1",
            "agent_id": "agent-sharedhost", "server_id": "agent-sharedhost",
            "endpoint": "192.0.2.10", "port": 2222,
            "host_key_fingerprint": "SHA256:" + "A" * 43,
            "administrative_ref": "demo6-dev",
            "capabilities": ["public_key_auth", "restricted_account", "sftp"],
        })
        self.assertTrue(any(call[0] == "related" and call[1] == "server-1"
                            for call in self.resources.calls))
        self.assertNotIn("private_key", target)
        self.assertNotIn("jail_root", target)

    def test_client_cannot_resolve_another_accounts_binding(self):
        self.assertIsNone(self.resolver().resolve("hosting-2", "server-2", "account-2"))
        self.assertFalse(any(call[3] == "account-2" for call in self.resources.calls))

    def test_superadmin_requires_core_issued_account_context(self):
        self.identity.current_identity = lambda: SimpleNamespace(
            authenticated=True, role="superadmin", subject_id="admin-1")
        target = self.resolver().resolve("hosting-2", "server-2", "account-2")
        self.assertEqual(target["administrative_ref"], "site-b")
        self.assertTrue(any(call[0] == "related" and call[4] == "account-2"
                            and call[5] is True for call in self.resources.calls))
        self.assertIsNone(self.resolver().resolve("hosting-2", "server-2", "unknown"))

    def test_missing_revoked_or_unrelated_binding_fails_closed(self):
        self.assertIsNone(self.resolver(bindings=()).resolve(
            "hosting-1", "server-1", "account-1"))
        revoked = {**self.binding1, "status": "revoked"}
        self.assertIsNone(self.resolver(bindings=(revoked,)).resolve(
            "hosting-1", "server-1", "account-1"))
        self.resources.links["server-1", "servers-manager.server.hosts_hosting"] = []
        self.assertIsNone(self.resolver().resolve("hosting-1", "server-1", "account-1"))

    def test_binding_source_revocation_takes_effect_on_next_resolution(self):
        state = {"bindings": [self.binding1, self.binding2]}
        resolver = RegistryValidatedSftpTargetResolver(resources=self.resources,
            identity=self.identity, client_context=self.client_context,
            account_context=self.account_context, agent_config=self.agent_config,
            bindings=lambda: state["bindings"])
        self.assertIsNotNone(resolver.resolve("hosting-1", "server-1", "account-1"))
        state["bindings"] = [{**self.binding1, "status": "revoked"}, self.binding2]
        self.assertIsNone(resolver.resolve("hosting-1", "server-1", "account-1"))

    def test_inactive_registry_resource_and_cross_account_relation_fail_closed(self):
        self.resources.items["hosting-1"] = resource(
            "hosting-1", "hosting", "account-1", status="inactive")
        self.assertIsNone(self.resolver().resolve("hosting-1", "server-1", "account-1"))
        self.resources.items["hosting-1"] = resource("hosting-1", "hosting", "account-1")
        self.resources.links["server-1", "servers-manager.server.hosts_hosting"] = [
            self.resources.items["hosting-2"]]
        self.assertIsNone(self.resolver().resolve("hosting-1", "server-1", "account-1"))

    def test_agent_profile_endpoint_fingerprint_and_capabilities_are_pinned(self):
        invalid = [
            {**self.binding1, "agent_id": "other-agent"},
            {**self.binding1, "administrative_ref": "unknown-profile"},
            {**self.binding1, "endpoint": "https://user@example.invalid/path"},
            {**self.binding1, "port": True},
            {**self.binding1, "host_key_fingerprint": "unverified"},
            {**self.binding1, "capabilities": ["sftp"]},
        ]
        for binding in invalid:
            with self.subTest(binding=binding):
                self.assertIsNone(self.resolver(bindings=(binding,)).resolve(
                    "hosting-1", "server-1", "account-1"))

    def test_duplicate_binding_key_is_configuration_error(self):
        with self.assertRaisesRegex(ValueError, "invalid_sftp_binding"):
            self.resolver(bindings=(self.binding1, self.binding1))

    def test_raw_agent_configuration_with_secret_fields_is_not_accepted(self):
        resolver = RegistryValidatedSftpTargetResolver(resources=self.resources,
            identity=self.identity, client_context=self.client_context,
            account_context=self.account_context,
            agent_config={**self.agent_config, "tls": {"private_key": "never-read"}},
            bindings=(self.binding1,))
        self.assertIsNone(resolver.resolve("hosting-1", "server-1", "account-1"))


if __name__ == "__main__":
    unittest.main()
