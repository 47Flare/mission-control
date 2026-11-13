import unittest

from domain_watcher.domains import DomainService
from domain_watcher.hosting import HostingRegistry, HostingRegistryError
from domain_watcher_fakes import AccountDirectory, Clock, DNS, Repository


class HostingRegistryTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.clock = Repository(), Clock()
        self.accounts = AccountDirectory()
        self.domains = DomainService(self.repo, DNS(), self.clock)
        self.registry = HostingRegistry(self.repo, self.repo, self.accounts, self.clock)

    def server(self, key="sharedhost1", hosting_type="47FLARE_SHARED", **kwargs):
        return self.registry.create_server(key=key, name=key, hosting_type=hosting_type,
            superadmin=True, **kwargs)

    def test_only_superadmin_can_create_and_archive_servers(self):
        with self.assertRaises(PermissionError):
            self.registry.create_server(key="sharedhost1", name="Shared", hosting_type="47FLARE_SHARED")
        server = self.server()
        archived = self.registry.archive_server(server.id, superadmin=True)
        self.assertEqual(archived.administrative_state, "ARCHIVED")
        with self.assertRaises(PermissionError):
            self.registry.archive_server(server.id)

    def test_account_server_associations_are_many_to_many_and_isolated(self):
        first, second = self.server(), self.server("sharedhost2")
        self.registry.assign_account("acct1", first.id, superadmin=True)
        self.registry.assign_account("acct2", first.id, superadmin=True)
        self.registry.assign_account("acct1", second.id, superadmin=True)
        self.assertEqual(set(self.registry.clients_for_server(first.id, superadmin=True)), {"acct1", "acct2"})
        self.assertEqual({s.id for s in self.registry.servers_for_account("acct1")}, {first.id, second.id})
        self.assertEqual({s.id for s in self.registry.servers_for_account("acct2")}, {first.id})
        with self.assertRaises(HostingRegistryError):
            self.registry.assign_account("missing", first.id, superadmin=True)

    def test_domain_hosting_change_preserves_history_and_empty_assignment(self):
        domain = self.domains.add_admin("store.example", "acct1")
        first, second = self.server(), self.server("dedicated1", hosting_type="47FLARE_DEDICATED")
        self.assertIsNone(self.registry.hosting_for_domain(domain.id, superadmin=True))
        self.registry.assign_domain(domain.id, first.id, superadmin=True)
        self.registry.assign_domain(domain.id, second.id, superadmin=True)
        history = self.repo.list_assignments("domain", domain.id)
        self.assertEqual(len(history), 2)
        self.assertIsNotNone(history[0].ended_at)
        self.assertIsNone(history[1].ended_at)
        self.assertEqual(self.registry.hosting_for_domain(domain.id, superadmin=True).id, second.id)
        self.registry.unassign_domain(domain.id, superadmin=True)
        self.assertIsNone(self.registry.hosting_for_domain(domain.id, superadmin=True))

    def test_server_properties_and_operational_manager_are_independent(self):
        server = self.server(physical_owner="customer", managed_by="47flare")
        self.assertEqual(server.physical_owner, "customer")
        self.assertEqual(server.managed_by, "47flare")
        changed = self.registry.update_server(server.id, superadmin=True,
            hosting_type="CUSTOMER_MANAGED_HOST", managed_by="customer")
        self.assertEqual(changed.physical_owner, "customer")
        self.assertEqual(changed.managed_by, "customer")

    def test_client_dto_redacts_infrastructure_and_unapproved_endpoints(self):
        server = self.server(description="Dedicated node", client_visible=True,
            public_hostname="web.example.org", public_connection_endpoint="connect.example.org",
            infrastructure_ref="pve-ref-12",
            service_endpoints={"sftp": "sftp.example.org", "http": "web.example.org"},
            client_visible_services=["sftp"])
        self.registry.assign_account("acct1", server.id, superadmin=True)
        view = self.registry.list_servers(account_id="acct1")[0]
        self.assertEqual(dict(view.service_endpoints), {"sftp": "sftp.example.org"})
        self.assertFalse(hasattr(view, "infrastructure_ref"))
        self.assertFalse(hasattr(view, "public_connection_endpoint"))
        self.assertEqual(self.registry.list_servers(account_id="acct2"), ())

    def test_private_targets_and_administrative_service_endpoints_rejected(self):
        with self.assertRaises(HostingRegistryError):
            self.server(public_connection_endpoint="10.0.0.1")
        with self.assertRaises(HostingRegistryError):
            self.server(service_endpoints={"ssh_admin": "ssh.example.org"})
        with self.assertRaises(HostingRegistryError):
            self.server(service_endpoints={"sftp": "sftp.example.org"}, client_visible_services=["http"])

    def test_failed_association_write_rolls_back(self):
        server = self.server()
        self.repo.fail_assignment_write = True
        with self.assertRaises(RuntimeError):
            self.registry.assign_account("acct1", server.id, superadmin=True)
        self.assertEqual(self.repo.list_assignments("account", "acct1"), ())

    def test_archiving_ends_relations_without_deleting_history(self):
        server = self.server()
        self.registry.assign_account("acct1", server.id, superadmin=True)
        archived = self.registry.archive_server(server.id, superadmin=True)
        rows = self.repo.list_assignments("account", "acct1")
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0].ended_at)
        self.assertEqual(self.registry.servers_for_account("acct1"), ())
        self.assertEqual(self.registry.list_servers(superadmin=True)[0].id, archived.id)

    def test_effective_target_and_sensitive_metadata_rules(self):
        domain = self.domains.add_admin("target.example", "acct1")
        server = self.server()
        assignment = self.registry.assign_domain(domain.id, server.id, superadmin=True,
            effective_target_type="container", effective_target_ref="vm-12")
        self.assertEqual(assignment.effective_target_ref, "vm-12")
        with self.assertRaises(HostingRegistryError):
            self.registry.assign_account("acct1", server.id, superadmin=True,
                                         metadata={"access_token": "do-not-store"})

    def test_suspended_server_is_not_assignable_or_client_visible(self):
        server = self.server()
        self.registry.assign_account("acct1", server.id, superadmin=True)
        self.registry.update_server(server.id, superadmin=True, administrative_state="SUSPENDED")
        self.assertEqual(self.registry.servers_for_account("acct1"), ())
        with self.assertRaises(HostingRegistryError):
            self.registry.assign_account("acct2", server.id, superadmin=True)


if __name__ == "__main__":
    unittest.main()
