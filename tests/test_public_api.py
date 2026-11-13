import unittest

from domain_watcher.domains import DomainService
from domain_watcher.hosting import HostingRegistry
from domain_watcher.public_api import DomainWatcherRegistryProvider, RegistryAccessDenied
from domain_watcher_fakes import AccountDirectory, Clock, DNS, Repository


class Access:
    def __init__(self, account_id, permissions, superadmin=False):
        self.account_id, self.permissions, self.superadmin = account_id, set(permissions), superadmin
    def active_account_id(self): return self.account_id
    def is_superadmin(self): return self.superadmin
    def authorize(self, permission, *, account_id=None, resource_id=None):
        del account_id, resource_id
        return permission in self.permissions


class PublicRegistryAPITests(unittest.TestCase):
    def setUp(self):
        self.repo, self.clock = Repository(), Clock()
        self.domain_service = DomainService(self.repo, DNS(), self.clock)
        self.hosting = HostingRegistry(self.repo, self.repo, AccountDirectory(), self.clock)
        permissions = {"domain-watcher:registry-view", "domain-watcher:hosting-view"}
        self.access = Access("acct1", permissions)
        self.provider = DomainWatcherRegistryProvider(self.repo, self.repo, self.access)
        self.provider.bind_hosting_registry(self.hosting)
        self.domain = self.domain_service.add_admin("store.example", "acct1")
        self.server = self.hosting.create_server(key="sharedhost1", name="Shared Host 1",
            hosting_type="47FLARE_SHARED", superadmin=True, client_visible=True,
            service_endpoints={"sftp": "sftp.example.org"}, client_visible_services=["sftp"])
        self.hosting.assign_account("acct1", self.server.id, superadmin=True)
        self.hosting.assign_domain(self.domain.id, self.server.id, superadmin=True)

    def test_account_domain_and_hosting_queries_are_scoped(self):
        domains = self.provider.list_account_domains("acct1")
        self.assertEqual([d.id for d in domains], [self.domain.id])
        self.assertEqual(domains[0].hosting_server_id, self.server.id)
        self.assertEqual(self.provider.get_domain_hosting(self.domain.id).id, self.server.id)
        self.assertEqual(len(self.provider.list_account_hosting_servers("acct1")), 1)

    def test_cross_account_scope_and_missing_permission_are_denied(self):
        with self.assertRaises(RegistryAccessDenied):
            self.provider.list_account_domains("acct2")
        no_permission = Access("acct1", set())
        denied = DomainWatcherRegistryProvider(self.repo, self.repo, no_permission)
        with self.assertRaises(RegistryAccessDenied):
            denied.get_domain(self.domain.id)

    def test_server_lookup_requires_account_relation_and_returns_safe_view(self):
        view = self.provider.get_hosting_server(self.server.id)
        self.assertEqual(dict(view.service_endpoints), {"sftp": "sftp.example.org"})
        other = self.hosting.create_server(key="external1", name="External Host",
            hosting_type="EXTERNAL_HOSTING", superadmin=True, infrastructure_ref="internal-ref")
        with self.assertRaises(RegistryAccessDenied):
            self.provider.get_hosting_server(other.id)


if __name__ == "__main__":
    unittest.main()
