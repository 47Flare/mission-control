"""Host-composed SFTP target binding for Servers Manager.

This module deliberately owns no database or second inventory. The trusted
composition supplies a projection of the agent's existing profile and its
dedicated SFTP listener configuration. Registry resources and relations remain
the authority for account, hosting and server identity.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence


_RELATIONS = {
    "server": "servers-manager.server.hosts_hosting",
    "virtual_machine": "servers-manager.virtual_machine.hosts_hosting",
    "container": "servers-manager.container.hosts_hosting",
}
_REQUIRED_CAPABILITIES = frozenset({"sftp", "public_key_auth", "restricted_account"})
_BINDING_FIELDS = frozenset({"account_id", "hosting_id", "server_resource_id",
    "agent_id", "agent_hosting_id", "administrative_ref", "endpoint", "port",
    "host_key_fingerprint", "capabilities", "status"})
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
_ADMIN_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")


class RegistryValidatedSftpTargetResolver:
    """Resolve only a configured binding matching an active Registry relation.

    ``bindings`` is an ephemeral, host-owned projection, not plugin storage.
    Each entry must map Registry account/hosting/server IDs to an existing
    profile in the agent's configured ``hostings`` mapping and to an explicitly
    configured client SFTP listener. Agent/API credentials are never accepted
    or returned here.
    """

    def __init__(self, *, resources, identity, client_context, account_context,
                 agent_config, bindings,
                 permission="sftp-manager:view"):
        self._resources = resources
        self._identity = identity
        self._client_context = client_context
        self._account_context = account_context
        self._agent_config_source = agent_config
        self._permission = permission
        self._bindings_source = bindings
        if not callable(bindings):
            self._validated_bindings(bindings)

    def resolve(self, hosting_id, server_resource_id, account_id):
        """Return the SFTP Manager target DTO or ``None`` when any check fails."""
        try:
            return self._resolve(hosting_id, server_resource_id, account_id)
        except Exception:
            # Missing scopes, revoked contexts, malformed config and Registry
            # failures all fail closed without disclosing internal details.
            return None

    def _resolve(self, hosting_id, server_resource_id, account_id):
        identity = self._identity.current_identity()
        if identity is None or identity.authenticated is not True:
            return None
        context = None
        explicit_context = False
        if identity.role == "superadmin":
            context = self._account_context(account_id)
            explicit_context = True
        else:
            context = self._client_context()
        if (context is None
                or getattr(context, "access_account_id", None) != account_id):
            return None

        hosting = self._get(hosting_id, context, explicit_context)
        server = self._get(server_resource_id, context, explicit_context)
        if (not self._active_resource(hosting, "hosting", account_id)
                or not server or getattr(server, "account_id", None) != account_id
                or getattr(server, "status", None) != "active"):
            return None
        relation_type = _RELATIONS.get(getattr(server, "type", None))
        if relation_type is None:
            return None
        related = self._related(server_resource_id, relation_type, context,
                                explicit_context)
        if not any(self._active_resource(item, "hosting", account_id)
                   and getattr(item, "id", None) == hosting_id for item in related):
            return None

        binding = self._binding_for(account_id, hosting_id, server_resource_id)
        if binding is None or binding.get("status") != "active":
            return None
        agent_config = (self._agent_config_source() if callable(self._agent_config_source)
                        else self._agent_config_source)
        if (not isinstance(agent_config, Mapping)
                or set(agent_config) != {"server_id", "hostings"}):
            return None
        agent_id = agent_config.get("server_id")
        if (not isinstance(agent_id, str) or not agent_id
                or binding.get("agent_id") != agent_id):
            return None
        administrative_ref = binding.get("administrative_ref")
        if not isinstance(administrative_ref, str) or not _ADMIN_REF.fullmatch(administrative_ref):
            return None
        profiles = agent_config.get("hostings")
        profile = profiles.get(administrative_ref) if isinstance(profiles, Mapping) else None
        if (not isinstance(profile, Mapping) or set(profile) != {"hosting_id"}
                or profile.get("hosting_id") != binding.get("agent_hosting_id")):
            return None

        endpoint = binding.get("endpoint")
        port = binding.get("port")
        fingerprint = binding.get("host_key_fingerprint")
        capabilities = binding.get("capabilities")
        if (not self._valid_endpoint(endpoint)
                or type(port) is not int or not 1 <= port <= 65535
                or not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint)
                or not isinstance(capabilities, (list, tuple, set, frozenset))
                or not _REQUIRED_CAPABILITIES.issubset(capabilities)):
            return None
        return {
            "management_state": "ready",
            "account_id": account_id,
            "hosting_id": hosting_id,
            "server_resource_id": server_resource_id,
            "agent_id": agent_id,
            "server_id": agent_id,
            "endpoint": endpoint,
            "port": port,
            "host_key_fingerprint": fingerprint,
            "administrative_ref": administrative_ref,
            "capabilities": sorted(_REQUIRED_CAPABILITIES),
        }

    def _get(self, resource_id, context, explicit_context):
        if explicit_context:
            return self._resources.get(resource_id, permission=self._permission,
                                       context=context)
        return self._resources.get(resource_id, permission=self._permission)

    def _related(self, resource_id, relation_type, context, explicit_context):
        if explicit_context:
            return self._resources.related(resource_id, relation_type,
                permission=self._permission, context=context)
        return self._resources.related(resource_id, relation_type,
            permission=self._permission)

    def _binding_for(self, account_id, hosting_id, server_resource_id):
        source = (self._bindings_source() if callable(self._bindings_source)
                  else self._bindings_source)
        entries = self._validated_bindings(source)
        return entries.get((account_id, hosting_id, server_resource_id))

    @staticmethod
    def _validated_bindings(source):
        if not isinstance(source, Sequence) or isinstance(source, (str, bytes)):
            raise ValueError("invalid_sftp_binding")
        entries = {}
        for raw in source:
            if not isinstance(raw, Mapping) or set(raw) != _BINDING_FIELDS:
                raise ValueError("invalid_sftp_binding")
            key = (raw.get("account_id"), raw.get("hosting_id"),
                   raw.get("server_resource_id"))
            if (not all(isinstance(value, str) and value for value in key)
                    or key in entries):
                raise ValueError("invalid_sftp_binding")
            entries[key] = dict(raw)
        return entries

    @staticmethod
    def _active_resource(resource, resource_type, account_id):
        return (resource is not None
                and getattr(resource, "type", None) == resource_type
                and getattr(resource, "account_id", None) == account_id
                and getattr(resource, "status", None) == "active")

    @staticmethod
    def _valid_endpoint(endpoint):
        if (not isinstance(endpoint, str) or not endpoint or len(endpoint) > 253
                or any(character.isspace() for character in endpoint)
                or any(character in endpoint for character in "/@\\?#")):
            return False
        try:
            ipaddress.ip_address(endpoint)
            return True
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9.-]+", endpoint):
                return False
            labels = endpoint.rstrip(".").split(".")
            return all(label and len(label) <= 63
                       and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
                       for label in labels)
