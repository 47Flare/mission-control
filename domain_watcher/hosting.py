"""Superadmin-owned hosting inventory and historical assignments."""
from __future__ import annotations

from dataclasses import replace
import ipaddress
import re
import uuid

from .contracts import HOSTING_TYPES, HostingAssignment, HostingServer, HostingServerView


class HostingRegistryError(ValueError):
    pass


def _public_endpoint(value):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 253 or any(c in value for c in "/@?#"):
        raise HostingRegistryError("endpoint must be a hostname or public IP without port/path")
    try:
        addr = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        try:
            hostname = value.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise HostingRegistryError("invalid endpoint hostname") from exc
        if len(hostname) > 253 or "." not in hostname:
            raise HostingRegistryError("invalid endpoint hostname")
        if hostname.endswith((".localhost", ".local", ".internal", ".test", ".example", ".invalid")):
            raise HostingRegistryError("reserved/internal hostname is not a public endpoint")
        if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
               for label in hostname.split(".")):
            raise HostingRegistryError("invalid endpoint hostname")
        return hostname
    if not addr.is_global:
        raise HostingRegistryError("private/reserved endpoint is not allowed")
    return str(addr)


class HostingRegistry:
    def __init__(self, repository, domain_repository, account_directory, clock):
        self.repo, self.domains = repository, domain_repository
        self.accounts, self.clock = account_directory, clock

    def create_server(self, *, key, name, hosting_type, physical_owner="unknown",
                      managed_by="47flare", description=None, public_hostname=None,
                      public_connection_endpoint=None, infrastructure_ref=None,
                      service_endpoints=None, client_visible=False,
                      client_visible_services=(), superadmin=False):
        if not superadmin:
            raise PermissionError("superadmin required")
        key = self._validate_key(key)
        if not isinstance(name, str) or not name.strip() or len(name) > 160:
            raise HostingRegistryError("server name is required")
        if hosting_type not in HOSTING_TYPES:
            raise HostingRegistryError("unsupported hosting type")
        if physical_owner not in {"47flare", "customer", "provider", "unknown"}:
            raise HostingRegistryError("invalid physical owner")
        if managed_by not in {"47flare", "customer", "provider"}:
            raise HostingRegistryError("invalid operational manager")
        if description is not None and (not isinstance(description, str) or len(description) > 2000):
            raise HostingRegistryError("description is too long")
        if infrastructure_ref is not None and (
                not isinstance(infrastructure_ref, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", infrastructure_ref)):
            raise HostingRegistryError("invalid infrastructure reference")
        if not isinstance(client_visible, bool):
            raise HostingRegistryError("client_visible must be boolean")
        if not isinstance(client_visible_services, (tuple, list)) or any(
                not isinstance(item, str) for item in client_visible_services):
            raise HostingRegistryError("client_visible_services must be a list")
        endpoints = self._validate_service_endpoints(service_endpoints or {})
        visible_services = tuple(client_visible_services or ())
        if not set(visible_services).issubset(endpoints):
            raise HostingRegistryError("client-visible endpoint must exist in service_endpoints")
        hostname = _public_endpoint(public_hostname)
        connection = _public_endpoint(public_connection_endpoint)
        now = self.clock.now()
        with self.repo.transaction():
            if self.repo.find_server(key):
                raise HostingRegistryError("server key already exists")
            server = HostingServer(uuid.uuid4().hex, key, name.strip(), hosting_type, "ACTIVE",
                now, now, physical_owner, managed_by, description, hostname, connection,
                infrastructure_ref, endpoints, bool(client_visible), visible_services)
            self.repo.save_server(server)
        return server

    def update_server(self, server_id, *, superadmin=False, **changes):
        if not superadmin:
            raise PermissionError("superadmin required")
        allowed = {"name", "hosting_type", "physical_owner", "managed_by", "description",
                   "administrative_state", "public_hostname", "public_connection_endpoint", "infrastructure_ref",
                   "service_endpoints", "client_visible", "client_visible_services"}
        if set(changes) - allowed:
            raise HostingRegistryError("unsupported server field")
        with self.repo.transaction():
            old = self.repo.get_server(server_id)
            if not old:
                raise HostingRegistryError("server not found")
            prepared = dict(changes)
            if "hosting_type" in prepared and prepared["hosting_type"] not in HOSTING_TYPES:
                raise HostingRegistryError("unsupported hosting type")
            if "administrative_state" in prepared and prepared["administrative_state"] not in {"ACTIVE", "SUSPENDED"}:
                raise HostingRegistryError("use archive operation for ARCHIVED state")
            if "physical_owner" in prepared and prepared["physical_owner"] not in {"47flare", "customer", "provider", "unknown"}:
                raise HostingRegistryError("invalid physical owner")
            if "managed_by" in prepared and prepared["managed_by"] not in {"47flare", "customer", "provider"}:
                raise HostingRegistryError("invalid operational manager")
            if "infrastructure_ref" in prepared and prepared["infrastructure_ref"] is not None and (
                    not isinstance(prepared["infrastructure_ref"], str)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", prepared["infrastructure_ref"])):
                raise HostingRegistryError("invalid infrastructure reference")
            if "client_visible" in prepared and not isinstance(prepared["client_visible"], bool):
                raise HostingRegistryError("client_visible must be boolean")
            if "client_visible_services" in prepared and (
                    not isinstance(prepared["client_visible_services"], (tuple, list))
                    or any(not isinstance(item, str) for item in prepared["client_visible_services"])):
                raise HostingRegistryError("client_visible_services must be a list")
            if "public_hostname" in prepared:
                prepared["public_hostname"] = _public_endpoint(prepared["public_hostname"])
            if "public_connection_endpoint" in prepared:
                prepared["public_connection_endpoint"] = _public_endpoint(prepared["public_connection_endpoint"])
            if "service_endpoints" in prepared:
                prepared["service_endpoints"] = self._validate_service_endpoints(prepared["service_endpoints"])
            visible = tuple(prepared.get("client_visible_services", old.client_visible_services))
            endpoints = prepared.get("service_endpoints", old.service_endpoints or {})
            if not set(visible).issubset(endpoints):
                raise HostingRegistryError("client-visible endpoint must exist in service_endpoints")
            if "name" in prepared and (not isinstance(prepared["name"], str) or not prepared["name"].strip()):
                raise HostingRegistryError("server name is required")
            if "name" in prepared and len(prepared["name"].strip()) > 160:
                raise HostingRegistryError("server name is too long")
            if "description" in prepared and prepared["description"] is not None and (
                    not isinstance(prepared["description"], str) or len(prepared["description"]) > 2000):
                raise HostingRegistryError("description is too long")
            if "client_visible_services" in prepared:
                prepared["client_visible_services"] = visible
            if "name" in prepared:
                prepared["name"] = prepared["name"].strip()
            server = replace(old, **prepared, updated_at=self.clock.now())
            self.repo.save_server(server)
        return server

    def archive_server(self, server_id, *, superadmin=False):
        if not superadmin:
            raise PermissionError("superadmin required")
        with self.repo.transaction():
            server = self.repo.get_server(server_id)
            if not server:
                raise HostingRegistryError("server not found")
            archived = replace(server, administrative_state="ARCHIVED", updated_at=self.clock.now())
            self.repo.save_server(archived)
            for kind in ("account", "domain"):
                for row in self.repo.list_assignments(kind):
                    if row.server_id == server_id and row.ended_at is None:
                        self.repo.save_assignment(replace(row, ended_at=archived.updated_at))
        return archived

    def assign_account(self, account_id, server_id, *, superadmin=False, metadata=None):
        if not superadmin:
            raise PermissionError("superadmin required")
        if not self.accounts.exists(account_id):
            raise HostingRegistryError("account unavailable")
        metadata = self._validate_metadata(metadata)
        with self.repo.transaction():
            server = self.repo.get_server(server_id)
            if not server or server.administrative_state != "ACTIVE":
                raise HostingRegistryError("server unavailable")
            existing = self.repo.list_assignments("account", account_id)
            active = next((a for a in existing if a.server_id == server_id and a.ended_at is None), None)
            if active:
                return active
            assignment = HostingAssignment(uuid.uuid4().hex, "account", account_id, server_id,
                                            self.clock.now(), metadata=dict(metadata or {}))
            self.repo.save_assignment(assignment)
        return assignment

    def assign_domain(self, domain_id, server_id, *, superadmin=False, metadata=None,
                      effective_target_type=None, effective_target_ref=None):
        if not superadmin:
            raise PermissionError("superadmin required")
        if not self.domains.get_domain(domain_id):
            raise HostingRegistryError("domain unavailable")
        metadata = self._validate_metadata(metadata)
        if effective_target_type not in {None, "server", "vm", "container", "external"}:
            raise HostingRegistryError("invalid effective target type")
        if effective_target_ref is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", effective_target_ref):
            raise HostingRegistryError("invalid effective target reference")
        with self.repo.transaction():
            server = self.repo.get_server(server_id)
            if not server or server.administrative_state != "ACTIVE":
                raise HostingRegistryError("server unavailable")
            rows = self.repo.list_assignments("domain", domain_id)
            for current in rows:
                if current.ended_at is None:
                    self.repo.save_assignment(replace(current, ended_at=self.clock.now()))
            assignment = HostingAssignment(uuid.uuid4().hex, "domain", domain_id, server_id,
                self.clock.now(), metadata=dict(metadata or {}),
                effective_target_type=effective_target_type,
                effective_target_ref=effective_target_ref)
            self.repo.save_assignment(assignment)
        return assignment

    def unassign_account(self, account_id, server_id, *, superadmin=False):
        if not superadmin:
            raise PermissionError("superadmin required")
        return self._end_assignment("account", account_id, server_id)

    def unassign_domain(self, domain_id, *, superadmin=False):
        if not superadmin:
            raise PermissionError("superadmin required")
        return self._end_assignment("domain", domain_id, None)

    def _end_assignment(self, kind, resource_id, server_id):
        ended = []
        with self.repo.transaction():
            for row in self.repo.list_assignments(kind, resource_id):
                if row.ended_at is None and (server_id is None or row.server_id == server_id):
                    closed = replace(row, ended_at=self.clock.now())
                    self.repo.save_assignment(closed)
                    ended.append(closed)
        return tuple(ended)

    def servers_for_account(self, account_id, *, superadmin=False):
        if not superadmin and not self.accounts.exists(account_id):
            return ()
        output = []
        for assignment in self.repo.list_assignments("account", account_id):
            if assignment.ended_at is not None:
                continue
            server = self.repo.get_server(assignment.server_id)
            if not server or server.administrative_state != "ACTIVE":
                continue
            output.append(server if superadmin else self.client_view(server))
        return tuple(output)

    def list_servers(self, *, superadmin=False, account_id=None):
        if superadmin:
            return tuple(self.repo.list_servers(include_archived=True))
        if not account_id:
            return ()
        allowed = {view.id for view in self.servers_for_account(account_id)}
        return tuple(self.client_view(server) for server in self.repo.list_servers()
                     if server.id in allowed and server.client_visible)

    def clients_for_server(self, server_id, *, superadmin=False):
        if not superadmin:
            raise PermissionError("superadmin required")
        return tuple(sorted({a.resource_id for a in self.repo.list_assignments("account")
                             if a.server_id == server_id and a.ended_at is None}))

    def domains_for_server(self, server_id, *, superadmin=False):
        if not superadmin:
            raise PermissionError("superadmin required")
        assignments = [a for a in self.repo.list_assignments("domain")
                       if a.server_id == server_id and a.ended_at is None]
        return tuple(domain for assignment in assignments
                     if (domain := self.domains.get_domain(assignment.resource_id)) is not None)

    def hosting_for_domain(self, domain_id, *, superadmin=False, account_id=None):
        domain = self.domains.get_domain(domain_id)
        if not domain or (not superadmin and (not account_id or domain.account_id != account_id)):
            raise PermissionError("domain unavailable")
        rows = [a for a in self.repo.list_assignments("domain", domain_id) if a.ended_at is None]
        if not rows:
            return None
        server = self.repo.get_server(rows[-1].server_id)
        if server is None:
            return None
        if not superadmin and (server.administrative_state != "ACTIVE" or not server.client_visible):
            return None
        return server if superadmin else self.client_view(server)

    @staticmethod
    def client_view(server):
        endpoints = server.service_endpoints or {}
        safe = {key: endpoints[key] for key in server.client_visible_services if key in endpoints}
        return HostingServerView(server.id, server.key, server.name, server.hosting_type,
                                 server.administrative_state,
                                 server.description if server.client_visible else None,
                                 safe if server.client_visible else {})

    @staticmethod
    def _validate_key(key):
        if not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,62}", key):
            raise HostingRegistryError("invalid server key")
        return key

    @staticmethod
    def _validate_service_endpoints(endpoints):
        if not isinstance(endpoints, dict) or len(endpoints) > 20:
            raise HostingRegistryError("service_endpoints must be a small mapping")
        output = {}
        for service, target in endpoints.items():
            if not isinstance(service, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", service):
                raise HostingRegistryError("invalid service endpoint key")
            if any(word in service.lower() for word in ("ssh", "proxmox", "management", "internal", "admin")):
                raise HostingRegistryError("administrative endpoints are not part of the hosting registry")
            output[service] = _public_endpoint(target)
        return output

    @staticmethod
    def _validate_metadata(metadata):
        if metadata is None:
            return {}
        if not isinstance(metadata, dict) or len(metadata) > 12:
            raise HostingRegistryError("assignment metadata must be a small mapping")
        if any(not isinstance(key, str) or len(key) > 48 or not isinstance(value, str) or len(value) > 160
               for key, value in metadata.items()):
            raise HostingRegistryError("assignment metadata must contain short text values")
        if any(any(word in key.lower() for word in ("password", "credential", "secret", "token", "ssh", "private", "key"))
               for key in metadata):
            raise HostingRegistryError("sensitive values are not allowed in assignment metadata")
        return dict(metadata)
