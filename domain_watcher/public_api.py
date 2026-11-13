"""Versioned, account-scoped query provider for trusted plugin-port consumers."""
from __future__ import annotations

from .contracts import (DOMAIN_REGISTRY_API_VERSION, DomainRegistryView,
                        RegistryAccessService)
from .hosting import HostingRegistry


class RegistryAccessDenied(PermissionError):
    pass


class DomainWatcherRegistryProvider:
    """Host may inject this object only to allowlisted plugins via plugin_ports.

    The access service is request-bound by Core from current Identity,
    ClientContext and AuthorizationService. Consumers cannot pass identity or
    account-scope assertions in method arguments.
    """
    api_version = DOMAIN_REGISTRY_API_VERSION

    def __init__(self, domain_repository, hosting_repository, access: RegistryAccessService):
        self.domains = domain_repository
        self.hosting_repository = hosting_repository
        self.access = access

    def _authorize(self, permission, account_id=None, resource_id=None):
        admin = bool(self.access.is_superadmin())
        if not admin and (not self.access.active_account_id()
                          or self.access.active_account_id() != account_id):
            raise RegistryAccessDenied("account scope mismatch")
        if not self.access.authorize(permission, account_id=account_id, resource_id=resource_id):
            raise RegistryAccessDenied("Core permission required")

    def list_account_domains(self, account_id):
        self._authorize("domain-watcher:registry-view", account_id)
        return tuple(self._domain_view(domain) for domain in self.domains.list_domains(account_id)
                     if domain.account_id == account_id and not domain.archived)

    def get_domain(self, domain_id):
        domain = self.domains.get_domain(domain_id)
        if not domain or domain.archived:
            return None
        self._authorize("domain-watcher:registry-view", domain.account_id, domain_id)
        return self._domain_view(domain)

    def list_account_hosting_servers(self, account_id):
        self._authorize("domain-watcher:hosting-view", account_id)
        registry = self._registry()
        return tuple(view for view in registry.list_servers(account_id=account_id)
                     if view.administrative_state == "ACTIVE")

    def get_domain_hosting(self, domain_id):
        domain = self.domains.get_domain(domain_id)
        if not domain or domain.archived:
            return None
        self._authorize("domain-watcher:hosting-view", domain.account_id, domain_id)
        registry = self._registry()
        server = registry.hosting_for_domain(domain_id, superadmin=True)
        if server is None:
            return None
        if not self.access.is_superadmin() and not server.client_visible:
            return None
        return registry.client_view(server)

    def get_hosting_server(self, server_id):
        if not self.access.is_superadmin() and not self.access.active_account_id():
            raise RegistryAccessDenied("active account required")
        registry = self._registry()
        server = self.hosting_repository.get_server(server_id)
        if server is None or server.administrative_state != "ACTIVE":
            return None
        if self.access.is_superadmin():
            self._authorize("domain-watcher:hosting-view", resource_id=server_id)
            return registry.client_view(server)
        account_id = self.access.active_account_id()
        self._authorize("domain-watcher:hosting-view", account_id, server_id)
        account_match = any(a.server_id == server_id and a.ended_at is None
                            for a in self.hosting_repository.list_assignments("account", account_id))
        domain_ids = {domain.id for domain in self.domains.list_domains(account_id)
                      if domain.account_id == account_id and not domain.archived}
        domain_match = any(a.server_id == server_id and a.ended_at is None
                           for domain_id in domain_ids
                           for a in self.hosting_repository.list_assignments("domain", domain_id))
        if not (account_match or domain_match):
            raise RegistryAccessDenied("server is not assigned to active account")
        if not server.client_visible:
            return None
        return registry.client_view(server)

    def _domain_view(self, domain):
        rows = [a for a in self.hosting_repository.list_assignments("domain", domain.id)
                if a.ended_at is None]
        return DomainRegistryView(domain.id, domain.name, domain.account_id, domain.verified,
                                  domain.archived, rows[-1].server_id if rows else None)

    def _registry(self):
        # Query methods are invoked inside the host-injected bundle, whose
        # account directory and clock are host-owned. Avoid a global registry.
        return getattr(self, "_hosting_registry")

    def bind_hosting_registry(self, registry: HostingRegistry):
        """Host composition binds the registry object before exposing this port."""
        self._hosting_registry = registry
