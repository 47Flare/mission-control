"""Host-owned composition for the verified SFTP Manager integration.

The instance file contains only explicit Registry-to-agent bindings and the
public SFTP listener pin. Agent credentials and repository storage remain in
the existing protected host locations used by the plugin's DEV adapter.
"""
from __future__ import annotations

import importlib
import json
import logging
import os
from pathlib import Path
import re
import stat
from collections.abc import Mapping


_CONFIG_NAME = "sftp-manager-host.json"
_CONFIG_KEYS = {"format", "agent_config", "bindings"}
_AGENT_ID = "sharedhost-demo6-dev"
_PROFILE_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_MAX_HOSTING_PROFILES = 32
_SFTP_ENDPOINT = "192.168.1.101"
_SFTP_PORT = 2222
_HOST_KEY_FINGERPRINT = "SHA256:r2WGXM8s9aneHp24tj5RRBYxZ+p2jOvWcdHMX6/QMV4"
_CAPABILITIES = {"sftp", "public_key_auth", "restricted_account"}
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
            or type(payload.get("format")) is not int or payload["format"] != 1):
        raise SftpHostConfigurationError("sftp_host_config_invalid")
    agent_config = payload.get("agent_config")
    if (not isinstance(agent_config, dict)
            or set(agent_config) != {"server_id", "hostings"}
            or agent_config["server_id"] != _AGENT_ID):
        raise SftpHostConfigurationError("sftp_host_agent_projection_invalid")
    profiles = agent_config.get("hostings")
    if (not isinstance(profiles, dict) or not profiles
            or len(profiles) > _MAX_HOSTING_PROFILES):
        raise SftpHostConfigurationError("sftp_host_profiles_invalid")
    agent_hosting_ids = set()
    for profile_ref, profile in profiles.items():
        if (not isinstance(profile_ref, str)
                or not _PROFILE_REF_RE.fullmatch(profile_ref)
                or not isinstance(profile, dict) or set(profile) != {"hosting_id"}
                or not _valid_registry_id(profile.get("hosting_id"))
                or profile["hosting_id"] in agent_hosting_ids):
            raise SftpHostConfigurationError("sftp_host_profile_invalid")
        agent_hosting_ids.add(profile["hosting_id"])
    bindings = payload.get("bindings")
    if not isinstance(bindings, list) or len(bindings) > 32:
        raise SftpHostConfigurationError("sftp_host_bindings_invalid")
    seen = set()
    for binding in bindings:
        if not isinstance(binding, dict) or set(binding) != _BINDING_KEYS:
            raise SftpHostConfigurationError("sftp_host_binding_invalid")
        key = (binding.get("account_id"), binding.get("hosting_id"),
               binding.get("server_resource_id"))
        if (not all(_valid_registry_id(item) for item in key)
                or key in seen):
            raise SftpHostConfigurationError("sftp_host_binding_invalid")
        seen.add(key)
        capabilities = binding.get("capabilities")
        administrative_ref = binding.get("administrative_ref")
        profile = (profiles.get(administrative_ref)
                   if isinstance(administrative_ref, str) else None)
        if (not isinstance(capabilities, (list, tuple, set, frozenset))
                or any(not isinstance(item, str) for item in capabilities)
                or set(capabilities) != _CAPABILITIES
                or binding.get("agent_id") != _AGENT_ID
                or not isinstance(profile, dict)
                or binding.get("agent_hosting_id") != profile.get("hosting_id")
                or binding.get("endpoint") != _SFTP_ENDPOINT
                or type(binding.get("port")) is not int
                or binding["port"] != _SFTP_PORT
                or binding.get("host_key_fingerprint") != _HOST_KEY_FINGERPRINT
                or binding.get("status") not in {"active", "revoked"}):
            raise SftpHostConfigurationError("sftp_host_binding_target_invalid")
    return {"agent_config": agent_config, "bindings": bindings}


def _valid_registry_id(value):
    return (isinstance(value, str) and 1 <= len(value) <= 160
            and not any(character.isspace() for character in value))


def build_sftp_manager_bundle(instance_root: str | Path, *, resources, identity,
                              client_context, account_context, audit,
                              demo_bundle_builder, target_resolver_class):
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

    def current_config():
        return load_sftp_host_configuration(instance_root)

    resolver = target_resolver_class(
        resources=resources,
        identity=identity,
        client_context=client_context,
        account_context=account_context,
        agent_config=lambda: (current_config() or {}).get("agent_config"),
        bindings=lambda: (current_config() or {}).get("bindings", ()),
    )
    composed = dict(bundle)
    composed.pop("hosting_resolver", None)
    composed["hosting_target_resolver"] = _AuditedTargetResolver(
        resolver, identity, audit)
    return composed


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
    resolver_module = importlib.import_module("servers_manager.sftp_binding")
    from .plugin_distributions import is_verified_plugin_module
    if (not is_verified_plugin_module("sftp_manager.dev_demo6")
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
        target_resolver_class=resolver_module.RegistryValidatedSftpTargetResolver)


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
