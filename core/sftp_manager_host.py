"""Host-owned composition for the verified SFTP Manager integration.

The instance file contains only explicit Registry-to-agent bindings and the
public SFTP listener pin. Agent credentials and repository storage remain in
the existing protected host locations used by the plugin's DEV adapter.
"""
from __future__ import annotations

import importlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import stat
from collections.abc import Mapping
from urllib.parse import urlsplit


_CONFIG_NAME = "sftp-manager-host.json"
_CONFIG_KEYS = {"format", "agent_config", "bindings"}
_AGENT_ID = "sharedhost-demo6-dev"
_LEGACY_PROFILE_LIMIT = 32
_SFTP_ENDPOINT = "192.168.1.101"
_SFTP_PORT = 2222
_CONTROL_ENDPOINT = "https://10.50.0.101:9443"
_HOST_KEY_FINGERPRINT = "SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4"
_CAPABILITIES = {"sftp", "public_key_auth", "restricted_account"}
_FINGERPRINT_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_AGENT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_PROFILE_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_MAX_AGENTS = 16
_MAX_PROFILES_PER_AGENT = 32
_MAX_BINDINGS = 128
_SFTP_PROFILE_STORAGE_ROOT = Path("/var/lib/47flare-sftp-manager-profiles")
_REPOSITORY_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
_REQUIRED_PORT_KEYS = {
    "sftp-manager", "core.account_context", "core.account_directory",
    "core.service_entitlements",
}
_REQUIRED_RESOURCE_TYPES = {
    "sftp_access", "hosting", "server", "virtual_machine", "container",
}
_REQUIRED_RESOURCE_RELATIONS = {
    "servers-manager.server.hosts_hosting",
    "servers-manager.virtual_machine.hosts_hosting",
    "servers-manager.container.hosts_hosting",
}
_BINDING_KEYS = {
    "account_id", "hosting_id", "server_resource_id", "agent_id",
    "agent_hosting_id", "administrative_ref", "endpoint", "port",
    "host_key_fingerprint", "capabilities", "status",
}


class SftpHostConfigurationError(ValueError):
    """Sanitized failure for an invalid host-owned SFTP configuration."""


def load_sftp_host_configuration(instance_root: str | Path):
    """Load strict, private, non-secret target bindings; absence disables SFTP."""
    path = Path(instance_root) / _CONFIG_NAME
    if not path.exists() and not path.is_symlink():
        return None
    _check_private_file(path)
    try:
        if path.stat().st_size > 32 * 1024:
            raise SftpHostConfigurationError("sftp_host_config_too_large")
        payload = json.loads(path.read_text(encoding="utf-8"))
    except SftpHostConfigurationError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SftpHostConfigurationError("sftp_host_config_invalid") from exc
    if (not isinstance(payload, dict) or set(payload) != _CONFIG_KEYS
            or type(payload.get("format")) is not int
            or payload["format"] not in {1, 2}):
        raise SftpHostConfigurationError("sftp_host_config_invalid")
    raw_bindings = payload.get("bindings")
    if (not isinstance(raw_bindings, list)
            or len(raw_bindings) > _MAX_BINDINGS):
        raise SftpHostConfigurationError("sftp_host_bindings_invalid")
    if payload["format"] == 1:
        agent_config = _normalize_legacy_agent_config(
            payload.get("agent_config"), raw_bindings)
    else:
        agent_config = _validate_multi_agent_config(payload.get("agent_config"))
    bindings = raw_bindings
    seen = set()
    repository_bindings = set()
    scope_bindings = set()
    for binding in bindings:
        if not isinstance(binding, dict) or set(binding) != _BINDING_KEYS:
            raise SftpHostConfigurationError("sftp_host_binding_invalid")
        key = (binding.get("account_id"), binding.get("hosting_id"),
               binding.get("server_resource_id"))
        if (not all(isinstance(item, str) and item for item in key)
                or key in seen):
            raise SftpHostConfigurationError("sftp_host_binding_invalid")
        seen.add(key)
        if (binding.get("status") not in {"active", "revoked"}
                or not _binding_matches_agent_profile(binding, agent_config)):
            raise SftpHostConfigurationError("sftp_host_binding_target_invalid")
        profile = (agent_config["agents"][binding["agent_id"]]
                   ["profiles"][binding["administrative_ref"]])
        repository_id = profile["repository_id"]
        scope = (binding["account_id"], binding["hosting_id"])
        if (scope in scope_bindings
                or (payload["format"] == 2
                    and repository_id in repository_bindings)):
            raise SftpHostConfigurationError(
                "sftp_host_repository_binding_ambiguous")
        scope_bindings.add(scope)
        repository_bindings.add(repository_id)
    return {"agent_config": agent_config, "bindings": bindings}


def _normalize_legacy_agent_config(agent_config, bindings):
    """Normalize the legacy single-agent format with explicit profiles.

    ``agent_config.hostings`` is a host-owned allowlist. Each binding carries
    the exact Registry account/hosting/server tuple and must select one of
    these profile references and its exact agent-side hosting ID.
    """
    if (not isinstance(agent_config, dict)
            or set(agent_config) != {"server_id", "hostings"}
            or agent_config["server_id"] != _AGENT_ID):
        raise SftpHostConfigurationError("sftp_host_agent_projection_invalid")
    raw_profiles = agent_config.get("hostings")
    if (not isinstance(raw_profiles, dict) or not raw_profiles
            or len(raw_profiles) > _LEGACY_PROFILE_LIMIT):
        raise SftpHostConfigurationError("sftp_host_profiles_invalid")
    profiles = {}
    agent_hosting_ids = set()
    for profile_ref, item in raw_profiles.items():
        if (not isinstance(profile_ref, str)
                or not _PROFILE_REF_RE.fullmatch(profile_ref)
                or not isinstance(item, dict) or set(item) != {"hosting_id"}
                or not _valid_identifier(item.get("hosting_id"))
                or item["hosting_id"] in agent_hosting_ids):
            raise SftpHostConfigurationError("sftp_host_profile_invalid")
        agent_hosting_ids.add(item["hosting_id"])
        profile_bindings = [binding for binding in bindings
                            if isinstance(binding, dict)
                            and binding.get("agent_id") == _AGENT_ID
                            and binding.get("administrative_ref") == profile_ref
                            and binding.get("agent_hosting_id") == item["hosting_id"]]
        profiles[profile_ref] = {
            "hosting_id": item["hosting_id"],
            # Format 1 intentionally retains the original single repository.
            # New isolated repositories are configured only in format 2.
            "repository_id": "demo6",
            "registry_account_ids": sorted({binding["account_id"]
                for binding in profile_bindings
                if _valid_identifier(binding.get("account_id"))}),
            "registry_server_ids": sorted({binding["server_resource_id"]
                for binding in profile_bindings
                if _valid_identifier(binding.get("server_resource_id"))}),
            "registry_hosting_ids": sorted({binding["hosting_id"]
                for binding in profile_bindings
                if _valid_identifier(binding.get("hosting_id"))}),
            "endpoint": _SFTP_ENDPOINT,
            "port": _SFTP_PORT,
            "host_key_fingerprint": _HOST_KEY_FINGERPRINT,
            "capabilities": sorted(_CAPABILITIES),
        }
    return {"agents": {
        _AGENT_ID: {
            "control_endpoint": _CONTROL_ENDPOINT,
            "profiles": profiles,
        }
    }}


def _validate_multi_agent_config(agent_config):
    """Validate the host-owned v2 agent/profile allowlist, never client input."""
    if not isinstance(agent_config, dict) or set(agent_config) != {"agents"}:
        raise SftpHostConfigurationError("sftp_host_agent_projection_invalid")
    agents = agent_config.get("agents")
    if (not isinstance(agents, dict) or not agents
            or len(agents) > _MAX_AGENTS):
        raise SftpHostConfigurationError("sftp_host_agents_invalid")
    normalized = {}
    for agent_id, raw_agent in agents.items():
        if (not isinstance(agent_id, str) or not _AGENT_ID_RE.fullmatch(agent_id)
                or not isinstance(raw_agent, dict)
                or set(raw_agent) != {"control_endpoint", "profiles"}
                or not _valid_control_endpoint(raw_agent.get("control_endpoint"))):
            raise SftpHostConfigurationError("sftp_host_agent_invalid")
        raw_profiles = raw_agent.get("profiles")
        if (not isinstance(raw_profiles, dict) or not raw_profiles
                or len(raw_profiles) > _MAX_PROFILES_PER_AGENT):
            raise SftpHostConfigurationError("sftp_host_profiles_invalid")
        profiles = {}
        for profile_ref, profile in raw_profiles.items():
            required = {"hosting_id", "registry_server_ids",
                        "registry_hosting_ids", "endpoint", "port",
                        "host_key_fingerprint", "capabilities"}
            if (not isinstance(profile_ref, str)
                    or not _PROFILE_REF_RE.fullmatch(profile_ref)
                    or not isinstance(profile, dict)
                    or set(profile) not in {frozenset(required),
                    frozenset(required | {"repository_id"})}):
                raise SftpHostConfigurationError("sftp_host_profile_invalid")
            repository_id = profile.get("repository_id")
            if (repository_id is None and agent_id == _AGENT_ID
                    and profile_ref == "demo6-dev"):
                repository_id = "demo6"
            if (not isinstance(repository_id, str)
                    or not _REPOSITORY_ID_RE.fullmatch(repository_id)):
                raise SftpHostConfigurationError("sftp_host_repository_id_invalid")
            if (not _valid_identifier(profile.get("hosting_id"))
                    or not _valid_identifier_list(profile.get("registry_server_ids"))
                    or not _valid_identifier_list(profile.get("registry_hosting_ids"))
                    or not _valid_private_ip(profile.get("endpoint"))
                    or type(profile.get("port")) is not int
                    or not 1 <= profile["port"] <= 65535
                    or not isinstance(profile.get("host_key_fingerprint"), str)
                    or not _FINGERPRINT_RE.fullmatch(profile["host_key_fingerprint"])
                    or not isinstance(profile.get("capabilities"), list)
                    or any(not isinstance(item, str)
                           for item in profile["capabilities"])
                    or set(profile["capabilities"]) != _CAPABILITIES
                    or len(profile["capabilities"]) != len(_CAPABILITIES)):
                raise SftpHostConfigurationError("sftp_host_profile_invalid")
            profiles[profile_ref] = {**profile, "repository_id": repository_id}
        normalized[agent_id] = {
            "control_endpoint": raw_agent["control_endpoint"],
            "profiles": profiles,
        }
    repository_ids = [profile["repository_id"]
        for agent in normalized.values()
        for profile in agent["profiles"].values()]
    if len(repository_ids) != len(set(repository_ids)):
        raise SftpHostConfigurationError("sftp_host_repository_binding_ambiguous")
    return {"agents": normalized}


def _binding_matches_agent_profile(binding, agent_config):
    capabilities = binding.get("capabilities")
    if (not isinstance(capabilities, (list, tuple, set, frozenset))
            or any(not isinstance(item, str) for item in capabilities)
            or set(capabilities) != _CAPABILITIES):
        return False
    agent_id = binding.get("agent_id")
    if not isinstance(agent_id, str):
        return False
    agent = agent_config["agents"].get(agent_id)
    if not isinstance(agent, dict):
        return False
    administrative_ref = binding.get("administrative_ref")
    if not isinstance(administrative_ref, str):
        return False
    profile = agent["profiles"].get(administrative_ref)
    if not isinstance(profile, dict):
        return False
    registry_accounts = profile.get("registry_account_ids")
    if (registry_accounts is not None
            and binding.get("account_id") not in registry_accounts):
        return False
    return (
        binding.get("agent_hosting_id") == profile["hosting_id"]
        and binding.get("server_resource_id") in profile["registry_server_ids"]
        and binding.get("hosting_id") in profile["registry_hosting_ids"]
        and binding.get("endpoint") == profile["endpoint"]
        and binding.get("port") == profile["port"]
        and binding.get("host_key_fingerprint") == profile["host_key_fingerprint"]
        and set(capabilities) == set(profile["capabilities"])
        and all(_valid_identifier(binding.get(key)) for key in
                ("account_id", "hosting_id", "server_resource_id"))
        and type(binding.get("port")) is int
    )


def _valid_identifier(value):
    return (isinstance(value, str) and 1 <= len(value) <= 160
            and not any(character.isspace() for character in value))


def _valid_identifier_list(value):
    return (isinstance(value, list) and 0 < len(value) <= _MAX_BINDINGS
            and all(_valid_identifier(item) for item in value)
            and len(value) == len(set(value)))


def _valid_private_ip(value):
    if not isinstance(value, str):
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_private and not (address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_unspecified)


def _valid_control_endpoint(value):
    if not isinstance(value, str) or len(value) > 255:
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == "https" and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment and parsed.path in {"", "/"}
            and parsed.port is not None and 1 <= parsed.port <= 65535
            and _valid_private_ip(parsed.hostname)
        )
    except (ValueError, TypeError):
        return False


def _profile_repository_path(repository_id):
    """Resolve a host-owned opaque ID below one fixed private storage root."""
    if (not isinstance(repository_id, str)
            or not _REPOSITORY_ID_RE.fullmatch(repository_id)
            or repository_id == "demo6"):
        raise SftpHostConfigurationError("sftp_host_repository_id_invalid")
    root = _SFTP_PROFILE_STORAGE_ROOT
    if root.is_symlink() or not root.is_dir():
        raise SftpHostConfigurationError("sftp_host_repository_root_unavailable")
    path = root / (repository_id + ".sqlite3")
    if path.parent != root or path.is_symlink() or not path.is_file():
        raise SftpHostConfigurationError("sftp_host_repository_unavailable")
    if os.name != "nt":
        root_stat, file_stat = root.stat(), path.stat()
        if (root_stat.st_uid != os.geteuid()
                or stat.S_IMODE(root_stat.st_mode) & 0o077
                or file_stat.st_uid != os.geteuid()
                or stat.S_IMODE(file_stat.st_mode) & 0o077
                or file_stat.st_nlink != 1):
            raise SftpHostConfigurationError(
                "sftp_host_repository_permissions_invalid")
    return path


class _ProfileRepositoryRouter:
    """Route plugin repository calls to one configured account/hosting store."""

    _ACCESS_ID_METHODS = frozenset({
        "finish_create", "begin_revoke", "finish_revoke", "begin_replace", "finish_replace",
        "set_registry_reference", "set_registry_relation",
    })

    def __init__(self, repositories_by_scope):
        if not repositories_by_scope:
            raise SftpHostConfigurationError("sftp_host_repository_binding_missing")
        self._repositories_by_scope = dict(repositories_by_scope)
        self._repositories = tuple({id(repo): repo
            for repo in self._repositories_by_scope.values()}.values())

    def list_accesses(self, client_id, hosting_id, *args, **kwargs):
        repository = self._repositories_by_scope.get((client_id, hosting_id))
        if repository is None:
            return ()
        return repository.list_accesses(client_id, hosting_id, *args, **kwargs)

    def begin_create(self, access, *args, **kwargs):
        repository = self._repositories_by_scope.get(
            (access.client_id, access.hosting_id))
        if repository is None:
            raise RuntimeError("SFTP repository binding is unavailable.")
        return repository.begin_create(access, *args, **kwargs)

    def get_access(self, access_id):
        matches = []
        for repository in self._repositories:
            access = repository.get_access(access_id)
            if access is not None:
                matches.append((repository, access))
        if len(matches) != 1:
            return None
        return matches[0][1]

    def __getattr__(self, name):
        if name not in self._ACCESS_ID_METHODS:
            raise AttributeError(name)

        def dispatch(access_id, *args, **kwargs):
            matches = []
            for repository in self._repositories:
                if repository.get_access(access_id) is not None:
                    matches.append(repository)
            if len(matches) != 1:
                raise RuntimeError(
                    "SFTP repository access is ambiguous or unavailable.")
            return getattr(matches[0], name)(access_id, *args, **kwargs)
        return dispatch


def build_sftp_manager_bundle(instance_root: str | Path, *, resources, identity,
                              client_context, account_context, audit,
                              demo_bundle_builder, target_resolver_class,
                              repository_class=None):
    """Compose existing SFTP repository/agent with the approved Registry resolver."""
    config = load_sftp_host_configuration(instance_root)
    if not config:
        return None
    active = [binding for binding in config["bindings"]
              if binding["status"] == "active"]
    if not active:
        return None
    # The existing builder validates the provisioned private repository and
    # mTLS material. Its legacy fixed resolver is deliberately discarded.
    first = active[0]
    bundle = demo_bundle_builder(first["account_id"], first["host_key_fingerprint"])
    if (not isinstance(bundle, Mapping)
            or bundle.get("repository") is None or bundle.get("agent") is None):
        raise SftpHostConfigurationError("sftp_host_agent_bundle_invalid")
    agent = bundle["agent"]
    if not isinstance(getattr(agent, "endpoints", None), dict):
        raise SftpHostConfigurationError("sftp_host_agent_endpoint_map_unavailable")
    agent.endpoints = {
        agent_id: item["control_endpoint"]
        for agent_id, item in config["agent_config"]["agents"].items()
    }
    repositories = {"demo6": bundle["repository"]}
    repositories_by_scope = {}
    for binding in active:
        profile = (config["agent_config"]["agents"][binding["agent_id"]]
                   ["profiles"][binding["administrative_ref"]])
        repository_id = profile["repository_id"]
        if repository_id not in repositories:
            if repository_class is None:
                raise SftpHostConfigurationError(
                    "sftp_host_repository_factory_unavailable")
            repository_path = _profile_repository_path(repository_id)
            repositories[repository_id] = repository_class(repository_path)
        scope = (binding["account_id"], binding["hosting_id"])
        if scope in repositories_by_scope:
            raise SftpHostConfigurationError(
                "sftp_host_repository_binding_ambiguous")
        repositories_by_scope[scope] = repositories[repository_id]
    repository_router = _ProfileRepositoryRouter(repositories_by_scope)

    def current_config():
        return load_sftp_host_configuration(instance_root)

    resolver = _ConfiguredAgentTargetResolver(
        resources=resources,
        identity=identity,
        client_context=client_context,
        account_context=account_context,
        config_loader=current_config,
        target_resolver_class=target_resolver_class,
    )
    composed = dict(bundle)
    composed["repository"] = repository_router
    composed.pop("hosting_resolver", None)
    composed["hosting_target_resolver"] = _AuditedTargetResolver(
        resolver, identity, audit)
    return composed


class _ConfiguredAgentTargetResolver:
    """Bind a request to one configured Registry binding, agent and profile.

    The official Servers Manager resolver remains responsible for current
    identity, account context, Registry resource/relation and permission checks.
    This host-owned adapter gives it only the selected agent's projection and
    the exact matching binding; it never presents a global agent list to the
    plugin resolver.
    """

    def __init__(self, *, resources, identity, client_context, account_context,
                 config_loader, target_resolver_class):
        self._resources = resources
        self._identity = identity
        self._client_context = client_context
        self._account_context = account_context
        self._config_loader = config_loader
        self._target_resolver_class = target_resolver_class

    def resolve(self, hosting_id, server_resource_id, account_id):
        try:
            config = self._config_loader()
            if not config:
                return None
            matching = [item for item in config["bindings"]
                        if item["account_id"] == account_id
                        and item["hosting_id"] == hosting_id
                        and item["server_resource_id"] == server_resource_id
                        and item["status"] == "active"]
            if len(matching) != 1:
                return None
            binding = matching[0]
            agent = config["agent_config"]["agents"].get(binding["agent_id"])
            if not isinstance(agent, dict):
                return None
            hostings = {
                profile_ref: {"hosting_id": profile["hosting_id"]}
                for profile_ref, profile in agent["profiles"].items()
            }
            resolver = self._target_resolver_class(
                resources=self._resources,
                identity=self._identity,
                client_context=self._client_context,
                account_context=self._account_context,
                agent_config={"server_id": binding["agent_id"],
                              "hostings": hostings},
                bindings=(binding,),
            )
            return resolver.resolve(hosting_id, server_resource_id, account_id)
        except Exception:
            return None


def compose_verified_sftp_manager_port(instance_root: str | Path, *,
                                       approved_sources, resource_registry,
                                       identity, client_context, authorization,
                                       account_context, plugin_manager_ref,
                                       audit):
    """Load only approved plugin modules and compose their existing SFTP port."""
    config = load_sftp_host_configuration(instance_root)
    if not config:
        return None
    by_name = {source.manifest.name: source for source in approved_sources}
    sftp_source = by_name.get("sftp-manager")
    servers_source = by_name.get("servers-manager")
    if sftp_source is None or servers_source is None:
        raise SftpHostConfigurationError("sftp_host_plugin_approval_missing")
    _validate_sftp_integration_approval(sftp_source, servers_source)

    # Register the verified importers before loading implementation helpers.
    # Factory construction has no operational side effects; PluginManager later
    # creates and registers its own lifecycle instances.
    sftp_source.loader()
    servers_source.loader()
    demo_module = importlib.import_module("sftp_manager.dev_demo6")
    repository_module = importlib.import_module("sftp_manager.repository")
    resolver_module = importlib.import_module("servers_manager.sftp_binding")
    from .plugin_distributions import is_verified_plugin_module
    if (not is_verified_plugin_module("sftp_manager.dev_demo6")
            or not is_verified_plugin_module("sftp_manager.repository")
            or not is_verified_plugin_module("servers_manager.sftp_binding")):
        raise SftpHostConfigurationError("sftp_host_plugin_origin_unverified")

    def active_plugin(plugin_id):
        if plugin_id == "core":
            return True
        manager = plugin_manager_ref.get("manager")
        return bool(manager is not None
                    and manager.states.get(plugin_id) == "enabled")

    resources = resource_registry.for_plugin(
        "sftp-manager", sftp_source.manifest,
        readable_types=sftp_source.resource_read_types,
        readable_relations=sftp_source.resource_read_relations,
        identity=identity,
        client_context=client_context,
        authorization=authorization,
        account_context_resolver=account_context,
        active_plugin=active_plugin)
    return build_sftp_manager_bundle(
        instance_root,
        resources=resources,
        identity=identity,
        client_context=client_context,
        account_context=account_context,
        audit=audit,
        demo_bundle_builder=demo_module.build_demo6_bundle,
        target_resolver_class=resolver_module.RegistryValidatedSftpTargetResolver,
        repository_class=repository_module.SQLiteAccessRepository)


def _validate_sftp_integration_approval(sftp_source, servers_source):
    """Require host allowlists and provider declarations before composition."""
    sftp_manifest = getattr(sftp_source, "manifest", None)
    servers_manifest = getattr(servers_source, "manifest", None)
    port_keys = set(getattr(sftp_source, "port_keys", ()))
    readable_types = set(getattr(sftp_source, "resource_read_types", ()))
    readable_relations = set(getattr(sftp_source, "resource_read_relations", ()))
    sftp_services = set(getattr(sftp_manifest, "services", ()))
    server_relations = {
        item.get("id") for item in
        getattr(servers_manifest, "resource_relations", ())
        if isinstance(item, Mapping)
    }
    if (sftp_manifest is None or servers_manifest is None
            or not _REQUIRED_PORT_KEYS.issubset(port_keys)
            or not _REQUIRED_RESOURCE_TYPES.issubset(readable_types)
            or not _REQUIRED_RESOURCE_RELATIONS.issubset(readable_relations)
            or "sftp-manager.access" not in sftp_services
            or not _REQUIRED_RESOURCE_RELATIONS.issubset(server_relations)):
        raise SftpHostConfigurationError("sftp_host_contract_approval_incomplete")


class _AuditedTargetResolver:
    """Audit only decision metadata; never log endpoint, pin, or credentials."""

    def __init__(self, resolver, identity, audit):
        self._resolver = resolver
        self._identity = identity
        self._audit = audit

    def resolve(self, hosting_id, server_resource_id, account_id):
        result = self._resolver.resolve(hosting_id, server_resource_id, account_id)
        actor = None
        try:
            current = self._identity.current_identity()
            actor = getattr(current, "subject_id", None)
        except Exception:
            pass
        try:
            self._audit.emit("sftp.host_target.resolve", {
                "actor_id": actor if isinstance(actor, str) else None,
                "account_id": account_id,
                "hosting_id": hosting_id,
                "server_resource_id": server_resource_id,
                "allowed": result is not None,
            })
        except Exception:
            return None
        return result


def _check_private_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise SftpHostConfigurationError("sftp_host_config_path_invalid")
    if os.name != "nt":
        info = path.stat()
        if (stat.S_IMODE(info.st_mode) & 0o077
                or (hasattr(os, "geteuid") and info.st_uid != os.geteuid())):
            raise SftpHostConfigurationError("sftp_host_config_permissions_invalid")
