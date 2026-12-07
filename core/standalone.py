"""Explicit standalone composition for a single-Core installation.

The instance bootstrap and login adapters own their SQLite database. This
module only composes their Core services and the existing Dashboard shell.
Optional packages are loaded only from a private, host-owned allowlist through
the verified distribution loader; the Web process never installs packages.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time

from .contracts import (AuthorizationRequest, ClientContext, Identity,
                        DashboardPreferencesSnapshot, DashboardReadData)
from .account_context import SuperadminAccountContextResolver
from .account_directory import OAuthAccountResolver, SuperadminAccountDirectory
from .plugin_state import SQLitePluginStateStore
from .plugin_configuration import SQLitePluginConfigurationStore
from .plugin_storage import SQLitePluginStorageProvider
from .resource_registry import SQLiteResourceRegistry
from .dns_resolver import DNSResolver


_INSTANCE_FORMAT = "47flare-standalone-v1"
_INSTANCE_CONFIG = {
    "format": _INSTANCE_FORMAT,
    "database": "standalone.sqlite3",
    "plugin_state_database": "plugin-state.sqlite",
    "session_key": "session.key",
}
_OPTIONAL_PLUGIN_ROOTS = frozenset({
    "filer_plugin", "maily", "sql_eler", "ticker_gateway", "hosting_plugin",
    "activity_plugin", "plugins",
})
_PLUGIN_CATALOG_FILE = "plugins.json"
_PLUGIN_CONFIG_DATABASE = "plugin-config.sqlite3"
_PLUGIN_CONFIG_KEY = "plugin-config.key"


def _customer_storage_port_is_approved(approved_port_keys, plugin_id, port_key):
    """Check host capability declaration without requiring Applied state.

    Scoped ports are bound while PluginManager composes a candidate runtime;
    its manager reference is not installed until composition completes. The
    host-owned source catalog is available before binding, and the storage
    provider separately rechecks active state on every measurement.
    """
    return port_key in approved_port_keys.get(plugin_id, ())


def _standalone_resource_admin_authorization_live(*, auth, account_context,
        actor_id, session_version, account_id, plugin_policy, operation_policy,
        resource_id):
    """Revalidate the same account/resource scope used when issuing the grant."""
    row = auth.store.get_active_admin(actor_id)
    if (not row or row["role"] != "superadmin"
            or row["session_version"] != session_version):
        return False
    context = account_context(account_id)
    if context is None:
        return False
    identity = Identity(actor_id, None, "superadmin", True)
    authorize_subject = getattr(auth.services.authorization,
                                "authorize_admin_subject", None)
    if not callable(authorize_subject):
        return False
    decision = authorize_subject(actor_id, session_version, AuthorizationRequest(
        identity=identity, permission="admin:resources:authorize", client=context,
        resource_id=resource_id, resource_type=plugin_policy.resource_type))
    return getattr(decision, "allowed", False) is True


def _standalone_assistant_action_admin_authorization_live(*, auth, administration,
        actor_id, session_version, account_id, plugin_policy, operation_policy,
        resource_id, target_kind="resource", target_resource_type=None):
    """Revalidate an OAuth action without depending on the browser account resolver."""
    row = auth.store.get_active_admin(actor_id)
    if (not row or row.get("role") != "superadmin"
            or row.get("session_version") != session_version
            or administration.account_is_active(account_id) is not True):
        return False
    authorize_subject = getattr(auth.services.authorization,
                                "authorize_admin_subject", None)
    if not callable(authorize_subject):
        return False
    context = ClientContext(account_id, account_id, True)
    identity = Identity(actor_id, None, "superadmin", True)
    resource_type = target_resource_type or plugin_policy.resource_type
    if target_kind == "account":
        # A destination account is a Core account target, not a plugin resource.
        # Require both visibility of the selected account and permission to
        # authorize its operational resource association.
        checks = (("admin:accounts:view", "account"),
                  ("admin:resources:authorize", "account"))
    elif target_kind == "resource":
        checks = (("admin:resources:authorize", resource_type),)
    else:
        return False
    for permission, exact_type in checks:
        decision = authorize_subject(actor_id, session_version, AuthorizationRequest(
            identity=identity, permission=permission, client=context,
            resource_id=resource_id, resource_type=exact_type))
        if getattr(decision, "allowed", False) is not True:
            return False
    return True


def _validate_standalone_imports(imported_modules, approved_sources):
    """Reject legacy imports and optional packages outside the host allowlist.

    A host-approved plugin is expected to import its entrypoint package when it
    is composed. The distribution resolver has already verified that package's
    installed files and import origin; this check protects the standalone from
    legacy modules and optional roots that have no corresponding approved
    source.
    """
    imported_roots = {name.split(".", 1)[0] for name in imported_modules
                      if isinstance(name, str) and name}
    if imported_roots.intersection({"auth", "legacy_dashboard_composition"}):
        raise StandaloneConfigurationError(
            "standalone composition imported legacy code")
    approved_roots = set()
    for source in approved_sources:
        entrypoint = getattr(getattr(source, "manifest", None), "entrypoint", None)
        if isinstance(entrypoint, str) and ":" in entrypoint:
            module_name = entrypoint.split(":", 1)[0]
            approved_roots.add(module_name.split(".", 1)[0])
    unapproved = imported_roots.intersection(_OPTIONAL_PLUGIN_ROOTS) - approved_roots
    if unapproved:
        raise StandaloneConfigurationError(
            "standalone composition imported unapproved optional code")
    optional_imports = imported_roots.intersection(_OPTIONAL_PLUGIN_ROOTS)
    if optional_imports:
        from .plugin_distributions import is_verified_plugin_module
        for root in optional_imports:
            if not is_verified_plugin_module(root):
                raise StandaloneConfigurationError(
                    "standalone composition imported optional code outside a verified distribution")


def _standalone_client_context(identity_service, client_access):
    """Resolve the selected local account into the typed host contract."""
    identity_resolver = getattr(identity_service, "current_identity", None)
    context_resolver = getattr(client_access, "current_context", None)
    if not callable(identity_resolver) or not callable(context_resolver):
        return None
    identity = identity_resolver()
    if (identity is None or identity.authenticated is not True
            or identity.role != "client"):
        return None
    try:
        selected = context_resolver()
    except Exception:
        return None
    if not isinstance(selected, dict):
        return None
    account_id = selected.get("account_id")
    if (not isinstance(account_id, str) or not account_id
            or identity.account_id != account_id):
        return None
    return ClientContext(account_id, account_id)


def _sql_gateway_policy_is_ready(*, policy, target_id, gateway_host,
                                 broker_client, plugin_manager):
    """Fail closed unless the selected SQL policy has its host operation and certificates."""
    expected = {
        "sql-manager.database": ("sql-manager:view", "view"),
        "sql-manager.database.write": ("sql-manager:sql-write", "sql-write"),
    }.get(target_id)
    if expected is None:
        return False
    permission, operation = expected
    return bool(
        policy.target_id == target_id
        and policy.plugin_id == "sql-manager"
        and policy.service_key == "sql-manager.sql"
        and policy.permission == permission
        and policy.resource_type == "database"
        and policy.admin_operation == operation
        and policy.broker_id is not None
        and policy.gateway_id in set(gateway_host.certificates.values())
        and policy.broker_id in set(gateway_host.broker_certificates.values())
        and broker_client is not None
        and plugin_manager.states.get("sql-manager") == "enabled")


class StandaloneConfigurationError(RuntimeError):
    """The standalone instance is absent, unsafe, or incomplete."""


def _absolute_instance_root(value: str | Path) -> Path:
    raw = Path(value).expanduser()
    if not raw.is_absolute() or ".." in raw.parts:
        raise StandaloneConfigurationError("instance root must be an absolute normalized path")
    if raw.is_symlink():
        raise StandaloneConfigurationError("instance root cannot be a symlink")
    return raw.resolve(strict=False)


def _check_private_path(path: Path, *, directory=False) -> None:
    if path.is_symlink():
        raise StandaloneConfigurationError("standalone files cannot be symlinks")
    if directory:
        if not path.is_dir():
            raise StandaloneConfigurationError("standalone root is not a directory")
    elif not path.is_file():
        raise StandaloneConfigurationError("standalone instance file is missing")
    if os.name != "nt":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise StandaloneConfigurationError("standalone instance permissions must exclude group and other")
        if hasattr(os, "geteuid") and path.stat().st_uid != os.geteuid():
            raise StandaloneConfigurationError("standalone instance must be owned by the current service identity")


def _write_new_file(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, mode)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor)
    if os.name != "nt":
        os.chmod(path, mode)


def _load_instance(root: Path) -> tuple[dict, str]:
    _check_private_path(root, directory=True)
    config_path = root / "standalone.json"
    key_path = root / "session.key"
    for path in (config_path, key_path):
        _check_private_path(path)
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise StandaloneConfigurationError("standalone configuration is invalid") from exc
    if config != _INSTANCE_CONFIG:
        raise StandaloneConfigurationError("standalone configuration does not match the supported format")
    key = key_path.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise StandaloneConfigurationError("standalone session key is invalid")
    return config, key


def _load_assistant_action_store_key(root: Path) -> bytes:
    path = root / "assistant-actions.key"
    _check_private_path(path)
    try:
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise StandaloneConfigurationError(
            "assistant action ledger key is unavailable") from exc
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise StandaloneConfigurationError("assistant action ledger key is invalid")
    return bytes.fromhex(value)


def _load_plugin_catalog(root: Path):
    """Read strict host approvals; package metadata alone never enables code."""
    from .plugin_sources import PluginDistributionSpec

    path = root / _PLUGIN_CATALOG_FILE
    if not path.exists():
        return ()
    _check_private_path(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise StandaloneConfigurationError("standalone plugin catalog is invalid") from exc
    if not isinstance(payload, dict) or set(payload) != {"format", "plugins"} or payload["format"] != 1:
        raise StandaloneConfigurationError("standalone plugin catalog has an unsupported format")
    entries = payload["plugins"]
    if not isinstance(entries, list) or len(entries) > 64:
        raise StandaloneConfigurationError("standalone plugin catalog has invalid entries")
    specs = []
    for item in entries:
        required = {"name", "distribution_name", "entry_point_name", "entry_point_value",
                    "module_name", "manifest_path", "port_keys", "initialize_on_startup"}
        optional = {"resource_read_types", "resource_read_relations",
                    "resource_authorization_policies", "platform_contexts",
                    "notification_event_approvals", "assistant_action_catalog_enabled",
                    "assistant_action_approvals"}
        if (not isinstance(item, dict) or not required.issubset(item)
                or set(item) - required - optional):
            raise StandaloneConfigurationError("standalone plugin catalog entry is invalid")
        if not isinstance(item["port_keys"], list):
            raise StandaloneConfigurationError("standalone plugin catalog capabilities are invalid")
        read_types = item.get("resource_read_types", [])
        read_relations = item.get("resource_read_relations", [])
        if not isinstance(read_types, list) or not isinstance(read_relations, list):
            raise StandaloneConfigurationError("standalone plugin resource scopes are invalid")
        raw_policies = item.get("resource_authorization_policies", [])
        if not isinstance(raw_policies, list) or len(raw_policies) > 32:
            raise StandaloneConfigurationError("standalone plugin authorization policies are invalid")
        raw_platform_contexts = item.get("platform_contexts", {})
        if not isinstance(raw_platform_contexts, dict) or len(raw_platform_contexts) > 16:
            raise StandaloneConfigurationError("standalone plugin platform contexts are invalid")
        raw_notification_approvals = item.get("notification_event_approvals", {})
        if not isinstance(raw_notification_approvals, dict) or len(raw_notification_approvals) > 100:
            raise StandaloneConfigurationError("standalone plugin notification approvals are invalid")
        assistant_catalog_enabled = item.get("assistant_action_catalog_enabled", False)
        assistant_action_approvals = item.get("assistant_action_approvals", {})
        if (type(assistant_catalog_enabled) is not bool
                or not isinstance(assistant_action_approvals, dict)
                or len(assistant_action_approvals) > 64
                or any(not isinstance(action_id, str)
                       or not re.fullmatch(
                           r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,127}", action_id)
                       or not action_id.startswith(item["name"] + ".")
                       or not isinstance(version, str)
                       or not re.fullmatch(r"\d+\.\d+\.\d+", version)
                       for action_id, version in assistant_action_approvals.items())):
            raise StandaloneConfigurationError(
                "standalone plugin assistant action approvals are invalid")
        try:
            from .resource_authorization import (
                AssistantActionTargetPolicy, PluginResourceAuthorizationPolicy,
                ResourceOperationPolicy)
            def parse_target_binding(value):
                required = {"command_plugin_id", "command_service_key", "capability",
                            "oauth_scope", "target_provider_id", "target_resource_type",
                            "target_service_key", "relation_type", "confirmation_class", "slots"}
                if not isinstance(value, dict) or set(value) != required \
                        or not isinstance(value["slots"], list):
                    raise ValueError("resource_authorization_target_binding_invalid")
                return AssistantActionTargetPolicy(
                    command_plugin_id=value["command_plugin_id"],
                    command_service_key=value["command_service_key"],
                    capability=value["capability"], oauth_scope=value["oauth_scope"],
                    target_provider_id=value["target_provider_id"],
                    target_resource_type=value["target_resource_type"],
                    target_service_key=value["target_service_key"],
                    relation_type=value["relation_type"],
                    confirmation_class=value["confirmation_class"],
                    slots=tuple(value["slots"]))
            policies = []
            for raw_policy in raw_policies:
                if (not isinstance(raw_policy, dict)
                        or set(raw_policy) != {"service_key", "resource_type", "operations"}
                        or not isinstance(raw_policy["operations"], dict)
                        or not 1 <= len(raw_policy["operations"]) <= 32):
                    raise ValueError("resource_authorization_policy_invalid")
                operations = {}
                for operation_name, raw_operation in raw_policy["operations"].items():
                    allowed_fields = {"permission", "required_permissions", "methods",
                                      "gateway_methods", "max_ttl_seconds", "gateway_targets"}
                    if (not isinstance(raw_operation, dict)
                            or set(raw_operation) - (allowed_fields | {
                                "assistant_action_versions",
                                "assistant_action_target_slots",
                                "assistant_action_policy_revisions",
                                "assistant_action_target_bindings"})
                            or not {"permission", "required_permissions", "methods"}.issubset(
                                raw_operation)
                            or not isinstance(raw_operation["required_permissions"], list)
                            or not isinstance(raw_operation["methods"], list)
                            or not isinstance(raw_operation.get("gateway_methods", []), list)
                            or not isinstance(raw_operation.get("gateway_targets", []), list)
                            or not isinstance(raw_operation.get("assistant_action_versions", {}), dict)
                            or not isinstance(raw_operation.get(
                                "assistant_action_target_slots", {}), dict)
                            or not isinstance(raw_operation.get(
                                "assistant_action_policy_revisions", {}), dict)
                            or not isinstance(raw_operation.get(
                                "assistant_action_target_bindings", {}), dict)
                            or any(not isinstance(slots, list)
                                   for slots in raw_operation.get(
                                       "assistant_action_target_slots", {}).values())):
                        raise ValueError("resource_authorization_operation_invalid")
                    operations[operation_name] = ResourceOperationPolicy(
                        permission=raw_operation["permission"],
                        required_permissions=tuple(raw_operation["required_permissions"]),
                        methods=tuple(raw_operation["methods"]),
                        gateway_methods=tuple(raw_operation.get("gateway_methods", [])),
                        max_ttl_seconds=raw_operation.get("max_ttl_seconds", 300),
                        gateway_targets=tuple(raw_operation.get("gateway_targets", [])),
                        assistant_action_versions=raw_operation.get(
                            "assistant_action_versions", {}),
                        assistant_action_target_slots={
                            action_id: tuple(slots) for action_id, slots in
                            raw_operation.get("assistant_action_target_slots", {}).items()},
                        assistant_action_policy_revisions=raw_operation.get(
                            "assistant_action_policy_revisions", {}),
                        assistant_action_target_bindings={
                            action_id: parse_target_binding(value)
                            for action_id, value in raw_operation.get(
                                "assistant_action_target_bindings", {}).items()},
                        )
                policies.append(PluginResourceAuthorizationPolicy(
                    plugin_id=item["name"], service_key=raw_policy["service_key"],
                    resource_type=raw_policy["resource_type"], operations=operations))
            specs.append(PluginDistributionSpec(
                name=item["name"], distribution_name=item["distribution_name"],
                entry_point_name=item["entry_point_name"],
                entry_point_value=item["entry_point_value"], module_name=item["module_name"],
                manifest_path=item["manifest_path"], port_keys=tuple(item["port_keys"]),
                initialize_on_startup=item["initialize_on_startup"],
                resource_read_types=tuple(read_types),
                resource_read_relations=tuple(read_relations),
                resource_authorization_policies=tuple(policies),
                platform_contexts=raw_platform_contexts,
                notification_event_approvals=raw_notification_approvals,
                assistant_action_catalog_enabled=assistant_catalog_enabled,
                assistant_action_approvals=assistant_action_approvals))
        except (TypeError, ValueError) as exc:
            raise StandaloneConfigurationError("standalone plugin catalog entry is invalid") from exc
    if len({spec.name for spec in specs}) != len(specs):
        raise StandaloneConfigurationError("standalone plugin catalog contains duplicate IDs")
    return tuple(specs)


def _resource_authorization_policies_for_specs(plugin_specs):
    """Combine fixed Core policies with policies explicitly supplied by host specs."""
    from .resource_authorization import (
        merge_sql_manager_assistant_action_extension,
        standalone_sql_manager_authorization_policy,
    )
    policies = {"sql-manager": standalone_sql_manager_authorization_policy()}
    for spec in plugin_specs:
        configured = getattr(spec, "resource_authorization_policies", ())
        if not configured:
            continue
        if spec.name in policies:
            if spec.name != "sql-manager":
                raise StandaloneConfigurationError(
                    "standalone resource authorization policy conflicts with a Core policy")
            try:
                policies[spec.name] = merge_sql_manager_assistant_action_extension(
                    policies[spec.name], configured)
            except ValueError as exc:
                raise StandaloneConfigurationError(
                    "standalone resource authorization policy conflicts with a Core policy"
                ) from exc
            continue
        policies[spec.name] = configured
    return policies


def _write_assistant_action_policy_runtime_snapshot(root: Path, role: str,
                                                    provider) -> None:
    """Record only loaded action ids, versions and revisions for the host promoter."""
    if role not in {"core", "worker"} or not isinstance(root, Path):
        raise StandaloneConfigurationError("assistant_action_policy_snapshot_invalid")
    actions = []
    for policy in provider.policies.values():
        for operation in policy.operations.values():
            versions = getattr(operation, "assistant_action_versions", {})
            revisions = getattr(operation, "assistant_action_policy_revisions", {})
            bindings = getattr(operation, "assistant_action_target_bindings", {})
            for action_id, version in versions.items():
                revision = revisions.get(action_id)
                if (not isinstance(action_id, str) or not isinstance(version, str)
                        or not isinstance(revision, str) or not revision
                        or action_id not in bindings):
                    raise StandaloneConfigurationError(
                        "assistant_action_policy_snapshot_invalid")
                actions.append({"action_id": action_id, "version": version,
                                "revision": revision})
    actions.sort(key=lambda item: item["action_id"])
    config_path = root / "plugins.json"
    # Lightweight standalone compositions may intentionally omit the host
    # plugin catalog. They must not publish a status snapshot that could be
    # mistaken for evidence of the DEV host's loaded policy.
    if not config_path.is_file() or config_path.is_symlink():
        return
    _check_private_path(config_path)
    config_hash = hashlib.sha256(config_path.read_bytes()).hexdigest()
    snapshot = {"format": 1, "role": role, "generated_at": time.time(),
                "pid": os.getpid(),
                "config_sha256": config_hash, "actions": actions}
    target = root / f"assistant-action-policy-status-{role}.json"
    if target.is_symlink():
        raise StandaloneConfigurationError("assistant_action_policy_snapshot_path_invalid")
    temporary = root / f".{target.name}.{os.getpid()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(temporary, flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(json.dumps(snapshot, sort_keys=True,
                                    separators=(",", ":")).encode("utf-8") + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        if os.name != "nt":
            directory_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def initialize_standalone_instance(instance_root: str | Path) -> Path:
    """Create private standalone files and initialize only dedicated SQLite stores.

    Existing identities and keys are never replaced. If the root already has
    unrelated content and no standalone marker, initialization fails closed.
    """
    root = _absolute_instance_root(instance_root)
    if not root.parent.is_dir():
        raise StandaloneConfigurationError("the parent of the standalone root must already exist")
    if not root.exists():
        root.mkdir(mode=0o700)
    elif not (root / "standalone.json").exists() and any(root.iterdir()):
        raise StandaloneConfigurationError("refusing to initialize a non-empty unmanaged directory")
    if os.name != "nt":
        os.chmod(root, 0o700)
    _check_private_path(root, directory=True)

    config_path = root / "standalone.json"
    if config_path.exists():
        _check_private_path(config_path)
        try:
            current = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise StandaloneConfigurationError("existing standalone configuration is invalid") from exc
        if current != _INSTANCE_CONFIG:
            raise StandaloneConfigurationError("existing standalone configuration is incompatible")
    else:
        _write_new_file(config_path, (json.dumps(_INSTANCE_CONFIG, sort_keys=True) + "\n").encode(), 0o600)

    key_path = root / "session.key"
    if not key_path.exists():
        _write_new_file(key_path, (secrets.token_hex(32) + "\n").encode("ascii"), 0o600)
    _load_instance(root)

    action_key_path = root / "assistant-actions.key"
    if not action_key_path.exists():
        if (root / "assistant-action-state.sqlite3").exists():
            raise StandaloneConfigurationError(
                "assistant action ledger key is missing for existing state")
        _write_new_file(action_key_path,
                        (secrets.token_hex(32) + "\n").encode("ascii"), 0o600)
    _load_assistant_action_store_key(root)

    database_path = root / _INSTANCE_CONFIG["database"]
    plugin_state_path = root / _INSTANCE_CONFIG["plugin_state_database"]
    for path in (database_path, plugin_state_path):
        if path.is_symlink():
            raise StandaloneConfigurationError("standalone database cannot be a symlink")

    old_umask = os.umask(0o077) if os.name != "nt" else None
    try:
        from .local_auth import LocalAuthStore
        LocalAuthStore(database_path).initialize_schema()
        from .administration import AdministrationStore
        AdministrationStore(database_path).initialize_schema()
        if os.name != "nt":
            os.chmod(database_path, 0o600)

        plugin_state = SQLitePluginStateStore(plugin_state_path)
        plugin_state.initialize_schema()
        if os.name != "nt":
            os.chmod(plugin_state_path, 0o600)
        plugin_config = SQLitePluginConfigurationStore(
            root / _PLUGIN_CONFIG_DATABASE, root / _PLUGIN_CONFIG_KEY)
        plugin_config.initialize_schema(create_key=True)
    finally:
        if old_umask is not None:
            os.umask(old_umask)
    return root


class _StandaloneDashboardReadModel:
    """Core Dashboard projection derived from the current identity and grants."""

    def __init__(self, store, client_access, *, domain_ownership_available=None):
        self.store, self.client_access = store, client_access
        self.domain_ownership_available = domain_ownership_available

    def read(self, identity):
        if identity.authenticated is not True:
            from flask import abort
            abort(403)
        if identity.role == "client":
            context = self.client_access.current_context()
            if not context or context["account_id"] != identity.account_id:
                from flask import abort
                abort(403)
            tools = ()
            tools = ({"category": ("Conta", "Account"),
                      "name": ("Os meus serviços", "My services"),
                      "description": ("Serviços associados à conta selecionada.",
                                      "Services associated with the selected account."),
                      "path": "/dashboard/client/services", "state": "operational",
                      "icon": "◇"},)
            if self.store.has_permission(identity.subject_id, identity.account_id, "servers:view"):
                tools = tools + ({"category": ("Recursos", "Resources"),
                          "name": ("Servidores", "Servers"),
                          "description": ("Recursos associados à conta selecionada.",
                                          "Resources linked to the selected account."),
                          "path": "/dashboard/client/resources", "state": "operational",
                          "icon": "▤"},)
            if callable(self.domain_ownership_available):
                try:
                    if self.domain_ownership_available(identity.account_id, identity.subject_id):
                        tools = tools + ({"category": ("Conta", "Account"),
                            "name": ("Domínios", "Domains"),
                            "description": ("Consultar e comprovar associações de domínios.",
                                            "Review and verify domain associations."),
                            "path": "/dashboard/client/domains", "state": "operational",
                            "icon": "◇"},)
                except Exception:
                    pass
            contexts = self.client_access.contexts()
            return DashboardReadData(
                tools=tools, client_links=(), client_context={"client": {"id": identity.account_id,
                    "name": context["name"]}}, ticket_access=False, ticket_manage=False,
                unread=0, context_count=len(contexts), admin=False)
        if identity.role != "superadmin":
            from flask import abort
            abort(403)
        return DashboardReadData(
            tools=({
                "category": ("Core", "Core"),
                "name": ("Gestor de plugins", "Plugin Manager"),
                "description": ("Catálogo instalado nesta instância Core.",
                                "Installed catalog for this Core instance."),
                "path": "/dashboard/admin/plugins",
                "state": "operational",
                "icon": "◇",
            }, {
                "category": ("Core", "Core"),
                "name": ("Clientes e contas", "Clients and accounts"),
                "description": ("Registar e gerir contas de cliente.",
                                "Create and manage client accounts."),
                "path": "/dashboard/admin/core/customers",
                "state": "operational",
                "icon": "◫",
            }, {
                "category": ("Core", "Core"),
                "name": ("Utilizadores", "Users"),
                "description": ("Registar utilizadores sem distribuir credenciais.",
                                "Register users without distributing credentials."),
                "path": "/dashboard/admin/core/users", "state": "operational", "icon": "◎",
            }, {
                "category": ("Core", "Core"),
                "name": ("Servidores", "Servers"),
                "description": ("Inventário administrativo por conta.",
                                "Administrative inventory by account."),
                "path": "/dashboard/admin/core/servers", "state": "operational", "icon": "▤",
            }, {
                "category": ("Core", "Core"),
                "name": ("Permissões", "Permissions"),
                "description": ("Consultar e gerir atribuições Core.",
                                "Review and manage Core grants."),
                "path": "/dashboard/admin/core/permissions", "state": "operational", "icon": "◇",
            }, {
                "category": ("Core", "Core"),
                "name": ("Logs e Auditoria", "Logs and Audit"),
                "description": ("Consultar eventos sanitizados do Core e dos plugins.",
                                "Review sanitised Core and plugin events."),
                "path": "/dashboard/admin/logs-audit", "state": "operational", "icon": "≋",
            }),
            client_links=(), client_context=None,
            ticket_access=False, ticket_manage=False, unread=0,
            context_count=0, admin=True,
        )


class _StandalonePreferences:
    """Persist Dashboard pins for the stable Superadmin identity."""

    def __init__(self, store):
        self.store = store

    @staticmethod
    def _scope(identity):
        if (identity.role not in {"superadmin", "client"}
                or identity.authenticated is not True
                or not isinstance(identity.subject_id, str) or not identity.subject_id):
            raise PermissionError("dashboard_preferences_forbidden")
        principal_kind = "admin" if identity.role == "superadmin" else "user"
        principal = principal_kind + ":" + hashlib.sha256(
            identity.subject_id.encode()).hexdigest()
        if identity.role == "superadmin":
            context_id = access_id = "admin"
        else:
            if not isinstance(identity.account_id, str) or not identity.account_id:
                raise PermissionError("dashboard_preferences_forbidden")
            context_id = access_id = "account:" + hashlib.sha256(
                identity.account_id.encode()).hexdigest()
        from .contracts import DashboardPreferenceScope
        return DashboardPreferenceScope(principal, context_id, access_id)

    def read(self, identity, visible_tools):
        scope = self._scope(identity)
        configured, paths = self.store.read_dashboard_pins(scope)
        visible = {item["path"] for item in visible_tools}
        defaults = [item["path"] for item in visible_tools[:4]]
        chosen = paths if configured else defaults
        return DashboardPreferencesSnapshot(
            enabled=True, pinned_paths=tuple(path for path in chosen if path in visible))

    def update(self, identity, path, action, visible_tools):
        scope = self._scope(identity)
        visible = tuple(item["path"] for item in visible_tools)
        self.store.update_dashboard_pin(scope, path, action, visible, visible[:4])


def _create_standalone_app_unlocked(instance_root: str | Path, *, acknowledge_plugin_state=True,
                                    synchronize_resource_registry_lifecycle=None,
                                    worker_mode=False,
                                    policy_snapshot_role=None,
                                    application_gateway_broker_lease_revoker=None,
                                    core_customer_create_policy=None):
    """Compose the real Core Dashboard with host-approved installed plugins."""
    root = _absolute_instance_root(instance_root)
    config, key = _load_instance(root)
    database_path = root / config["database"]
    plugin_state_path = root / config["plugin_state_database"]
    for path in (database_path, plugin_state_path):
        _check_private_path(path)

    from .authorization_coordinator import CoreAuthorizationCoordinator
    authorization_coordinator = CoreAuthorizationCoordinator(
        root / "authorization-coordinator.sqlite3")
    from .administration import AdministrationStore
    session_key = bytes.fromhex(key)
    rate_limit_key = hmac.digest(session_key, b"47flare-standalone-rate-limit-v1", "sha256")
    assistant_action_store_key = _load_assistant_action_store_key(root)
    from .local_auth import create_local_auth_components
    dev_environment = os.environ.get("CORE_ENVIRONMENT", "").strip().casefold() == "development"
    explicitly_noncommercial = os.environ.get("CORE_COMMERCIAL_PRODUCTION", "").strip() == "0"
    dev_test_users_host_enabled = dev_environment and explicitly_noncommercial
    dev_test_automation_enabled = (dev_test_users_host_enabled
        and os.environ.get("CORE_DEV_TEST_AUTOMATION_ENABLED", "").strip() == "1")
    dev_test_automation_credentials = None
    if dev_test_automation_enabled:
        from .dev_test_automation import load_credentials, DevTestAgentCredentialError
        dev_test_automation_credentials = os.environ.get(
            "CORE_DEV_TEST_AUTOMATION_CREDENTIALS_FILE", "")
        try:
            load_credentials(dev_test_automation_credentials)
        except DevTestAgentCredentialError as exc:
            raise StandaloneConfigurationError(
                "DEV test automation credentials are invalid") from exc
    administration = AdministrationStore(
        database_path, dev_test_users_host_enabled=dev_test_users_host_enabled,
        authorization_coordinator=authorization_coordinator)
    from .domain_ownership import DomainOwnershipStore, DomainOwnershipDirectory
    domain_ownership = DomainOwnershipStore(
        root / "domain-ownership.sqlite3",
        account_is_active=administration.account_is_active,
        authorization_coordinator=authorization_coordinator)
    domain_ownership.initialize_schema()
    auth = create_local_auth_components(database_path, rate_limit_key=rate_limit_key,
        administration_store=administration,
        authorization_coordinator=authorization_coordinator)
    administration.migrate_supported_schema()
    administration.require_schema()
    administration.synchronize_local_admins()
    if auth.store.admin_exists() is not True:
        raise StandaloneConfigurationError("bootstrap a Superadmin before serving the standalone Dashboard")
    if auth.services.sessions is None:
        raise StandaloneConfigurationError("standalone Core session lifecycle is unavailable")

    plugin_state = SQLitePluginStateStore(plugin_state_path)
    plugin_config = SQLitePluginConfigurationStore(
        root / _PLUGIN_CONFIG_DATABASE, root / _PLUGIN_CONFIG_KEY)
    plugin_config.initialize_schema(create_key=True)
    resource_registry = SQLiteResourceRegistry(
        root / "resource-registry.sqlite3",
        service_is_active=administration.resource_service_is_active,
        services_for_account=administration.resource_services_for_account,
        core_servers_for_account=administration.resource_registry_servers_for_account,
        authorization_coordinator=authorization_coordinator,
        account_is_active=administration.account_is_active,
        account_revision=administration.account_target_revision,
        service_revision=administration.resource_service_revision)
    resource_registry.initialize_schema()
    plugin_specs = _load_plugin_catalog(root)
    from .plugin_sources import core_plugin_sources
    from .plugin_permissions import SQLitePluginPermissionLifecycle
    approved_sources = core_plugin_sources(additional_plugin_specs=plugin_specs)
    approved_source_ids = {source.manifest.name for source in approved_sources}
    catalog_ids = {spec.name for spec in plugin_specs}
    if not catalog_ids.issubset(approved_source_ids):
        raise StandaloneConfigurationError("an approved plugin distribution is unavailable or invalid")
    approved_customer_storage_ports = {
        source.manifest.name: frozenset(source.port_keys)
        for source in approved_sources
    }
    from .customer_storage import SQLiteCustomerStorage
    plugin_manager_ref = {}
    oauth_store_ref = {}

    def customer_storage_plugin_active(plugin_id):
        manager = plugin_manager_ref.get("manager")
        return bool(manager is not None and manager.states.get(plugin_id) == "enabled")

    def customer_storage_port_approved(plugin_id, port_key):
        return _customer_storage_port_is_approved(
            approved_customer_storage_ports, plugin_id, port_key)

    def customer_storage_audit(event, actor_id, account_id, _resource_ref, _result):
        administration.audit_customer_storage(actor_id, account_id, event)

    from .hosting_storage import HostingStorageMeasurementResolver
    hosting_storage_measure = HostingStorageMeasurementResolver(
        registry_path=resource_registry.path,
        instance_root=root,
        plugin_is_active=customer_storage_plugin_active,
        service_is_active=administration.resource_service_is_active,
        account_is_active=administration.account_is_active)

    customer_storage = SQLiteCustomerStorage(
        resource_registry.path,
        service_is_active=administration.resource_service_is_active,
        plugin_is_active=customer_storage_plugin_active,
        plugin_port_is_approved=customer_storage_port_approved,
        account_is_active=administration.account_is_active,
        audit=customer_storage_audit,
        hosting_measure=hosting_storage_measure.measure)
    customer_storage.initialize_schema()
    plugin_storage = SQLitePluginStorageProvider(root / "plugin-data")
    account_context = SuperadminAccountContextResolver(
        auth.services.identity, auth.services.authorization,
        administration.account_is_active)
    from .platform_context import PlatformContextProvider
    platform_context_provider = PlatformContextProvider(
        bindings={spec.name: dict(spec.platform_contexts)
                  for spec in plugin_specs if spec.platform_contexts},
        identity=auth.services.identity,
        authorization=auth.services.authorization,
        account_is_active=administration.account_is_active,
        account_has_memberships=administration.account_has_memberships,
        service_id_resolver=administration.resource_service_id_for_key,
        service_is_active=administration.resource_service_is_active,
        audit=lambda event, fields: auth.services.audit.emit(event, fields))
    from .resource_authorization import (
        SQLiteResourceAuthorizationProvider)

    def resource_admin_authorize(identity, context, policy, operation, resource_id):
        decision = auth.services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission="admin:resources:authorize", client=context,
            resource_id=resource_id, resource_type=policy.resource_type))
        return getattr(decision, "allowed", False) is True

    def resource_admin_authorization_live(*, actor_id, session_version, account_id,
                                          plugin_policy, operation_policy, resource_id):
        # Gateway mTLS requests have no browser cookie. Rebuild only the active
        # Superadmin identity from the canonical auth store, then re-run Core
        # authorization for the exact account/resource on every protected call.
        return _standalone_resource_admin_authorization_live(
            auth=auth, account_context=account_context, actor_id=actor_id,
            session_version=session_version, account_id=account_id,
            plugin_policy=plugin_policy, operation_policy=operation_policy,
            resource_id=resource_id)

    def resource_plugin_active(plugin_id):
        manager = plugin_manager_ref.get("manager")
        return bool(manager is not None and manager.states.get(plugin_id) == "enabled")

    def resource_permission_declared(plugin_id, permission):
        manager = plugin_manager_ref.get("manager")
        source = manager.sources.get(plugin_id) if manager is not None else None
        return bool(source and manager.states.get(plugin_id) == "enabled"
                    and permission in source.manifest.permissions)

    resource_authorization = SQLiteResourceAuthorizationProvider(
        root / "resource-authorizations.sqlite3",
        policies=_resource_authorization_policies_for_specs(plugin_specs),
        identity=auth.services.identity,
        account_context_resolver=account_context,
        account_is_active=administration.account_is_active,
        services_for_account=administration.resource_services_for_account,
        service_is_active=administration.resource_service_is_active,
        plugin_is_active=resource_plugin_active,
        resource_is_active=lambda **values: resource_registry.is_active_resource(
            **values, active_plugin=resource_plugin_active),
        admin_authorize=resource_admin_authorize,
        admin_authorization_is_live=resource_admin_authorization_live,
        assistant_action_admin_authorization_is_live=lambda **values:
            _standalone_assistant_action_admin_authorization_live(
                auth=auth, administration=administration, **values),
        authorization_coordinator=authorization_coordinator,
        plugin_permission_is_declared=resource_permission_declared,
        oauth_family_is_active=lambda family_id, client_id: bool(
            oauth_store_ref.get("store") is not None
            and oauth_store_ref["store"].family_is_active(family_id, client_id)),
        audit=lambda event, fields: auth.services.audit.emit(event, fields))
    client_context = getattr(auth.services, "client_context", None)
    if not callable(client_context):
        client_context = lambda: _standalone_client_context(
            auth.services.identity, auth.client_access)

    def domain_ownership_plugin_active(plugin_id):
        manager = plugin_manager_ref.get("manager")
        return bool(manager is not None and manager.states.get(plugin_id) == "enabled")

    def domain_ownership_source_resolver(plugin_id):
        manager = plugin_manager_ref.get("manager")
        if manager is None:
            raise RuntimeError("domain ownership provider unavailable")
        return manager.invoke_domain_plugin_hook(
            plugin_id, "domain_ownership_provider")

    def domain_migration_plugin_hook(plugin_id, hook, *args):
        manager = plugin_manager_ref.get("manager")
        if manager is None:
            raise RuntimeError("domain migration provider unavailable")
        return manager.invoke_domain_plugin_hook(plugin_id, hook, *args)

    domain_ownership_directory = DomainOwnershipDirectory(
        domain_ownership,
        identity=auth.services.identity,
        authorization=auth.services.authorization,
        client_context=client_context,
        account_context_resolver=account_context,
        service_id_resolver=administration.resource_service_id_for_key,
        service_is_active=administration.resource_service_is_active,
        plugin_is_active=domain_ownership_plugin_active,
        ownership_source_resolver=domain_ownership_source_resolver,
        audit=auth.services.audit)
    from .domain_migration import DomainOwnershipMigrationService
    domain_migration = DomainOwnershipMigrationService(
        domain_ownership, registry_path=resource_registry.path,
        identity=auth.services.identity, authorization=auth.services.authorization,
        plugin_is_active=domain_ownership_plugin_active,
        service_is_active=administration.resource_service_is_active,
        resource_is_active=lambda **values: resource_registry.is_active_resource(
            **values, active_plugin=resource_plugin_active),
        plugin_host_hook=domain_migration_plugin_hook,
        audit=auth.services.audit)
    from .service_entitlements import AccountServiceEntitlements
    service_entitlements = AccountServiceEntitlements(
        administration, auth.services.identity, auth.services.authorization,
        client_context, account_context, administration.available_service_id_for_key,
        audit=auth.services.audit)
    gateway_readiness = {}

    def sql_gateway_target_ready(*, target_id, account_id, server_id, resource_id,
                                 permission="sql-manager:view"):
        check = gateway_readiness.get("check")
        if not callable(check):
            return False
        return check(target_id=target_id, account_id=account_id,
                     server_id=server_id, resource_id=resource_id,
                     permission=permission)

    from .sql_manager_port import SqlManagerHostPort
    sql_manager_port = SqlManagerHostPort(
        root, identity=auth.services.identity,
        authorization=auth.services.authorization,
        client_context=client_context,
        account_context_resolver=account_context,
        service_id_resolver=administration.available_service_id_for_key,
        service_is_available=administration.account_service_is_available,
        service_entitlements=service_entitlements,
        audit=auth.services.audit,
        gateway_target_ready=sql_gateway_target_ready)
    from .application_gateway_signon_host import (
        broker_client_from_config, load_signon_host_config)
    signon_host_config = load_signon_host_config(root)
    broker_client = broker_client_from_config(signon_host_config)
    from .plugin_events import SQLitePluginEventOutbox
    event_outbox = SQLitePluginEventOutbox(
        root / "plugin-events.sqlite3", identity=auth.services.identity,
        authorization=auth.services.authorization,
        client_context=client_context,
        account_is_active=administration.account_is_active,
        service_is_active=administration.resource_service_is_active,
        resolve_service_id=administration.resource_service_id_for_key,
        audit=auth.services.audit, worker_mode=worker_mode)
    from .notifications import NotificationStore
    notification_store = NotificationStore(event_outbox, audit=auth.services.audit)
    from .user_preferences import SQLiteUserPreferences, resolve_email_language
    user_preferences = SQLiteUserPreferences(
        event_outbox.path, identity=auth.services.identity, audit=auth.services.audit)
    account_directory = SuperadminAccountDirectory(
        auth.services.identity, auth.services.authorization,
        administration.active_accounts_for_plugin_admin,
        resolve_admin_context=account_context,
        client_context=client_context,
        account_is_active=administration.account_is_active,
        audit=auth.services.audit)
    oauth_account_resolver = OAuthAccountResolver(
        auth.services.authorization,
        administration.active_account_summary,
        administration.account_is_active)
    sftp_manager_host_port = None
    try:
        from .sftp_manager_host import compose_verified_sftp_manager_port
        sftp_manager_host_port = compose_verified_sftp_manager_port(
            root,
            approved_sources=approved_sources,
            resource_registry=resource_registry,
            identity=auth.services.identity,
            client_context=client_context,
            authorization=auth.services.authorization,
            account_context=account_context,
            plugin_manager_ref=plugin_manager_ref,
            audit=auth.services.audit)
    except Exception:
        # Keep unrelated Core plugins available; SFTP remains unavailable
        # until its private host binding and verified adapters are valid.
        logging.getLogger(__name__).warning("sftp_manager_host_port_unavailable")
    log_viewer_host_port = None
    if any(source.manifest.name == "log-viewer" for source in approved_sources):
        try:
            from .log_viewer_host import compose_log_viewer_host_port
            log_viewer_host_port = compose_log_viewer_host_port(
                root,
                approved_sources=approved_sources,
                resource_registry=resource_registry,
                identity=auth.services.identity,
                client_context=client_context,
                account_context=account_context,
                authorization=auth.services.authorization,
                service_entitlements=service_entitlements,
                active_plugin=resource_plugin_active)
        except Exception as exc:
            # Log Viewer is optional; a missing/invalid host binding must not
            # prevent unrelated Core routes or plugins from starting.
            reason = getattr(exc, "code", None)
            if isinstance(reason, str) and re.fullmatch(r"log_viewer_[a-z0-9_]{1,80}", reason):
                logging.getLogger(__name__).warning(
                    "log_viewer_host_port_unavailable reason=%s", reason)
            else:
                logging.getLogger(__name__).warning("log_viewer_host_port_unavailable")
    services = replace(
        auth.services,
        client_context=client_context,
        plugin_permission_lifecycle=SQLitePluginPermissionLifecycle(administration, approved_sources),
        plugin_configuration=plugin_config,
        resource_registry=resource_registry,
        user_preferences=user_preferences,
        plugin_ports={
            **dict(auth.services.plugin_ports),
            "core.plugin_storage": plugin_storage,
            "core.account_context": account_context,
            "core.platform_context": platform_context_provider,
            "core.account_directory": account_directory,
            "core.events": event_outbox,
            "core.service_entitlements": service_entitlements,
            "core.resource_authorization": resource_authorization,
            "core.customer_storage": customer_storage,
            "core.domain_ownership": domain_ownership_directory,
            # PluginManager exposes a scoped view only when the private,
            # host-owned PluginDistributionSpec approves this exact port.
            "core.domain_migration": domain_migration,
            "core.dns_resolver": DNSResolver(),
            "sql-manager.sql": sql_manager_port,
            **({"sftp-manager": sftp_manager_host_port}
               if sftp_manager_host_port is not None else {}),
            **({"log-viewer": log_viewer_host_port}
               if log_viewer_host_port is not None else {}),
            **({"sql-manager.signon": _StandaloneBrokerCleanupPort(broker_client)}
               if broker_client is not None else {}),
        })
    try:
        auth = replace(auth, services=services)
    except TypeError:
        # Lightweight host test doubles need not use the production dataclass.
        auth.services = services

    from .dashboard import create_modular_dashboard_app
    before_modules = set(sys.modules)
    app = create_modular_dashboard_app(
        secret_key=key,
        services=services,
        enabled_plugins=(),
        additional_plugin_specs=plugin_specs,
        include_core_dashboard_shell=True,
        dashboard_read_model=_StandaloneDashboardReadModel(
            administration, getattr(auth, "client_access", None),
            domain_ownership_available=lambda account_id, subject_id: (
                domain_ownership_plugin_active("domain-watcher")
                and "domain-watcher:view" in manager.permissions
                and bool((service_id := administration.resource_service_id_for_key(
                    account_id, "domain-watcher.domains", "domain-watcher"))
                    and administration.resource_service_is_active(
                        account_id, service_id, "domain-watcher")
                    and administration.has_permission(
                        subject_id, account_id, "domain-watcher:view")))),
        dashboard_preferences_port=_StandalonePreferences(administration),
        plugin_state_store=plugin_state,
        acknowledge_plugin_state=acknowledge_plugin_state,
        synchronize_resource_registry_lifecycle=(
            acknowledge_plugin_state if synchronize_resource_registry_lifecycle is None
            else synchronize_resource_registry_lifecycle),
        standalone_root=root,
        local_auth_components=auth,
        csrf_protector=auth.csrf,
        host_config={
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            # The WSGI entrypoint may set this true only for the trusted HTTPS proxy profile.
            "SESSION_COOKIE_SECURE": False,
            "SESSION_REFRESH_EACH_REQUEST": False,
        },
        template_folder=str(Path(__file__).resolve().parents[1] / "templates"),
        account_selection=getattr(auth, "client_access", None),
    )
    from .plugin_audit import install_request_correlation
    install_request_correlation(app)
    app.extensions["47flare.domain_ownership"] = domain_ownership

    manager = app.extensions.get("47flare.plugin_manager")
    plugin_manager_ref["manager"] = manager
    expected_ids = {spec.name for spec in plugin_specs}
    if (manager is None or set(manager.trusted_plugins) != approved_source_ids
            or set(manager.sources) != approved_source_ids):
        raise StandaloneConfigurationError("standalone Core did not compose the approved plugin catalog")
    permission_provider = getattr(services.authorization,
                                  "_set_plugin_permission_provider", None)
    if callable(permission_provider):
        permission_provider(lambda: manager.permissions)
    if set(manager.states) - approved_source_ids:
        raise StandaloneConfigurationError("standalone Core composed an unapproved plugin")
    if plugin_specs and "47flare.plugin_admin.read_only" in app.extensions:
        raise StandaloneConfigurationError("standalone Plugin Manager is unexpectedly read-only")
    _validate_standalone_imports(set(sys.modules) - before_modules,
                                 manager.sources.values())
    app.extensions["47flare.standalone.config"] = config
    app.extensions["47flare.administration.store"] = administration
    app.extensions["47flare.authorization_coordinator"] = authorization_coordinator
    app.extensions["47flare.dev_test_users.host_enabled"] = dev_test_users_host_enabled
    app.extensions["47flare.dev_test_automation.enabled"] = dev_test_automation_enabled
    app.extensions["47flare.plugin_configuration.store"] = plugin_config
    app.extensions["47flare.resource_registry"] = resource_registry
    app.extensions["47flare.customer_storage"] = customer_storage
    app.extensions["47flare.plugin_event_outbox"] = event_outbox
    app.extensions["47flare.notification_store"] = notification_store
    app.extensions["47flare.user_preferences"] = user_preferences
    app.extensions["47flare.standalone.plugin_catalog"] = tuple(
        source.manifest.name for source in approved_sources)
    app.extensions["47flare.local_auth_store"] = auth.store
    from .application_gateway import (load_standalone_gateway_host,
                                      register_gateway_launch_route,
                                      standalone_launch_context)
    try:
        gateway_host = load_standalone_gateway_host(
            instance_root=root, administration=administration,
            auth_store=auth.store, plugin_manager=manager,
            resource_registry=resource_registry,
            admin_resource_authorization=resource_authorization,
            broker_lease_revoker=(application_gateway_broker_lease_revoker
                                  or (broker_client.revoke_session
                                      if broker_client is not None else None)))
    except Exception as exc:
        raise StandaloneConfigurationError("standalone application gateway configuration is invalid") from exc
    if gateway_host is not None:
        def check_sql_gateway_target(*, target_id, account_id, server_id, resource_id,
                                     permission="sql-manager:view"):
            policies = [policy for (_gateway, target), policy in gateway_host.policies.items()
                        if target == target_id]
            if len(policies) != 1:
                return False
            policy = policies[0]
            expected_required = (("sql-manager:view", "sql-manager:sql-write")
                                 if permission == "sql-manager:sql-write"
                                 else ("sql-manager:view",))
            if (not _sql_gateway_policy_is_ready(
                    policy=policy, target_id=target_id, gateway_host=gateway_host,
                    broker_client=broker_client, plugin_manager=manager)
                    or policy.permission != permission
                    or tuple(policy.required_permissions) != expected_required
                    or permission not in manager.permissions):
                return False
            try:
                from flask import session as current_session
                standalone_launch_context(
                    session_data=current_session, target_id=target_id,
                    account_id=account_id, resource_id=resource_id,
                    host=gateway_host, identity_service=manager.services.identity,
                    administration=administration, plugin_manager=manager,
                    resource_registry=resource_registry,
                    admin_resource_authorization=resource_authorization,
                    issue_admin_authorization=False)
                # The configured private SQL endpoint must be a server
                # assigned to this account; _config_resolver above also
                # revalidates its service entitlement and private settings.
                assignment = sql_manager_port._read_configuration()["accounts"].get(account_id)
                return (isinstance(assignment, dict)
                        and server_id in assignment.get("server_ids", ()))
            except Exception:
                return False

        gateway_readiness["check"] = check_sql_gateway_target
        app.extensions["47flare.application_gateway.host"] = gateway_host
        register_gateway_launch_route(
            app, gateway_host,
            context_from_session=lambda session_data, target_id, account_id, resource_id:
                standalone_launch_context(
                    session_data=session_data, target_id=target_id,
                    account_id=account_id, resource_id=resource_id,
                    host=gateway_host, identity_service=manager.services.identity,
                    administration=administration, plugin_manager=manager,
                    resource_registry=resource_registry,
                    admin_resource_authorization=resource_authorization),
            csrf_validate=auth.csrf.validate_current_request)
    # Host Bootstrap & Lifecycle is a separate, optional control plane. Its
    # browser route is enabled only by a private host-owned allowlist; the
    # callback listener is served by its own mTLS-only systemd process.
    from .host_lifecycle_gateway import configure_standalone_host_lifecycle
    try:
        configure_standalone_host_lifecycle(
            app, instance_root=root, database_path=database_path,
            identity_service=manager.services.identity,
            authorization=manager.services.authorization, csrf=auth.csrf)
    except Exception as exc:
        raise StandaloneConfigurationError(
            "standalone host lifecycle configuration is invalid") from exc
    from .transactional_mail import CoreTransactionalMailer
    mailer = CoreTransactionalMailer.from_environment()
    app.extensions["47flare.core_transactional_mailer"] = mailer
    from .password_recovery import (PasswordRecoveryStore,
                                    configured_public_origin,
                                    register_password_recovery)
    recovery_store = PasswordRecoveryStore(
        database_path, key=rate_limit_key,
        authorization_coordinator=authorization_coordinator)
    recovery_store.initialize_schema()

    def recovery_email_language(kind, subject, accept_language):
        account_language = None
        if kind == "client":
            try:
                account_language = administration.account_email_language_for_user(subject)
            except Exception:
                pass
        return resolve_email_language(user_preferences, str(subject),
                                      account_language=account_language,
                                      accept_language=accept_language)

    register_password_recovery(
        app, store=recovery_store, csrf=auth.csrf, mailer=mailer,
        public_origin=configured_public_origin(),
        email_language_resolver=recovery_email_language)
    from .password_recovery_pages import register_password_recovery_pages
    register_password_recovery_pages(app, csrf=auth.csrf)
    from .notifications import NotificationDispatcher
    notification_policies = {
        plugin_id: source.manifest.notification_events
        for plugin_id, source in manager.sources.items()
        if source.manifest.notification_events
    }
    active_notification_plugins = {
        plugin_id for plugin_id in notification_policies
        if manager.states.get(plugin_id) == "enabled"
    }
    dispatcher = NotificationDispatcher(
        event_outbox, notification_store, administration, mailer,
        policies=notification_policies, active_plugins=active_notification_plugins,
        delivery_guards=manager.notification_delivery_guards,
        resource_registry=resource_registry,
        active_plugin=lambda plugin_id: manager.states.get(plugin_id) == "enabled",
        audit=auth.services.audit)
    app.extensions["47flare.notification_dispatcher"] = dispatcher
    from .notification_routes import register_notification_routes
    register_notification_routes(app, notification_store, dispatcher,
                                 administration, getattr(auth, "client_access", None),
                                 auth.services.identity, auth.services.authorization,
                                 auth.csrf, manager)
    from .administration_routes import register_administration_routes
    register_administration_routes(app, administration, getattr(auth, "client_access", None))
    from .audit_center import CoreAuditCenter, register_audit_center_routes
    try:
        retention_days = int(os.environ.get("CORE_AUDIT_RETENTION_DAYS", "365"))
        log_retention_days = int(os.environ.get("CORE_LOG_RETENTION_DAYS", "30"))
    except (TypeError, ValueError) as exc:
        raise StandaloneConfigurationError("Core log retention configuration is invalid") from exc
    audit_center = CoreAuditCenter(
        instance_root=root, administration_store=administration,
        plugin_ids_provider=lambda: tuple(manager.sources),
        retention_days=retention_days, log_retention_days=log_retention_days,
        ensure_indexes=acknowledge_plugin_state)
    app.extensions["47flare.audit_center"] = audit_center
    register_audit_center_routes(app, audit_center, administration, csrf=auth.csrf)
    if dev_test_automation_enabled:
        from .dev_test_automation import create_blueprint
        app.register_blueprint(create_blueprint(
            store=administration, credentials_path=dev_test_automation_credentials))
    from .phase_b_routes import register_phase_b_routes
    register_phase_b_routes(app, administration, customer_storage=customer_storage,
                            domain_ownership=domain_ownership)
    from .domain_routes import register_domain_routes
    register_domain_routes(app, administration, domain_ownership, DNSResolver())
    from .domain_migration_routes import register_domain_migration_routes
    register_domain_migration_routes(app, domain_migration)
    if getattr(auth, "client_access", None) is not None:
        app.extensions["47flare.client_access"] = auth.client_access
    from .standalone_google import register_standalone_google
    google_enabled = register_standalone_google(app, root=root,
        database_path=database_path, store=administration, services=manager.services,
        client_access=getattr(auth, "client_access", None), csrf=auth.csrf, auth_store=auth.store)
    app.extensions["47flare.google_oidc.enabled"] = google_enabled
    from .external_oauth import register_external_oauth
    oauth_adapter = register_external_oauth(
        app, root=root,
        issuer=os.environ.get("CORE_EXTERNAL_OAUTH_ISSUER", ""),
        rate_key=rate_limit_key,
        introspection_secret=os.environ.get("CORE_MCP_INTROSPECTION_SECRET", ""),
        resource_uri=os.environ.get("CORE_MCP_RESOURCE_URI", "") or None,
        identity_service=services.identity, sessions=services.sessions,
        store=administration, auth_store=auth.store,
        local_authorization=services.authorization, plugin_manager=manager,
        resource_registry=resource_registry, account_directory=account_directory,
        oauth_account_resolver=oauth_account_resolver,
        account_context=account_context, audit=services.audit, csrf=auth.csrf,
        action_store_key=assistant_action_store_key,
        resource_authorization=resource_authorization,
        authorization_coordinator=authorization_coordinator,
        core_customer_create_policy=core_customer_create_policy)
    if oauth_adapter is not None:
        oauth_store_ref["store"] = oauth_adapter.oauth_store

    @app.context_processor
    def standalone_template_identity():
        identity = manager.services.identity.current_identity()
        preferences = None
        if identity is not None and user_preferences is not None:
            try:
                snapshot = user_preferences.current()
                preferences = {
                    "language": snapshot.language,
                    "language_preference": snapshot.language_preference,
                    "theme": snapshot.theme,
                }
            except Exception:
                # Preferences are optional presentation state; a store outage
                # must not make otherwise-authorized dashboard pages fail.
                preferences = None
        return {"core_identity_role": identity.role if identity else None,
                "core_user_preferences": preferences}

    if policy_snapshot_role is not None:
        _write_assistant_action_policy_runtime_snapshot(
            root, policy_snapshot_role, resource_authorization)
    return app


def create_standalone_app(instance_root: str | Path, *, acknowledge_plugin_state=True,
                          synchronize_resource_registry_lifecycle=None,
                          worker_mode=False, policy_snapshot_role=None,
                          application_gateway_broker_lease_revoker=None,
                          coordinate_deployments=False,
                          core_customer_create_policy=None):
    """Compose against stable plugin state without blocking worker callbacks.

    Compositions are serialized separately because plugin initialization may
    include transactional schema setup. The shared operations lock lets the
    Core and worker start without waiting for periodic callbacks; host-owned
    state changes and artifact promotion still take the exclusive operations
    lock.
    """
    root = _absolute_instance_root(instance_root)
    from .plugin_operation_lock import PluginOperationLock
    owner = ("plugin_worker_composition" if worker_mode
             else "core_standalone_composition")
    from contextlib import nullcontext
    from .deployment_lock import deployment_lock
    global_guard = deployment_lock("shared", timeout=300) if coordinate_deployments else nullcontext()
    with global_guard:
        with PluginOperationLock(root, timeout=300, owner=owner,
                                 namespace="composition").exclusive():
            with PluginOperationLock(root, timeout=300, owner=owner).shared():
                return _create_standalone_app_unlocked(
                    root, acknowledge_plugin_state=acknowledge_plugin_state,
                    synchronize_resource_registry_lifecycle=(
                        acknowledge_plugin_state
                        if synchronize_resource_registry_lifecycle is None
                        else synchronize_resource_registry_lifecycle),
                    worker_mode=worker_mode,
                    policy_snapshot_role=policy_snapshot_role,
                    application_gateway_broker_lease_revoker=
                        application_gateway_broker_lease_revoker,
                    core_customer_create_policy=core_customer_create_policy)


def _serve(instance_root: str | Path, port: int) -> int:
    if type(port) is not int or not 1024 <= port <= 65535:
        raise SystemExit("port must be an integer between 1024 and 65535")
    app = create_standalone_app(instance_root, policy_snapshot_role="core",
                                coordinate_deployments=True)
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False,
            threaded=True)
    return 0


def _serve_application_gateway_host(instance_root: str | Path, bind: str, port: int,
                                    certificate: str | Path, private_key: str | Path,
                                    client_ca: str | Path) -> int:
    from .application_gateway import (create_gateway_authorization_app,
                                      create_mtls_server)
    # This isolated mTLS authorization service must never acknowledge plugin
    # composition on behalf of the separately running Dashboard process.
    core_app = create_standalone_app(
        instance_root, acknowledge_plugin_state=False,
        synchronize_resource_registry_lifecycle=False,
        coordinate_deployments=True)
    host = core_app.extensions.get("47flare.application_gateway.host")
    if host is None:
        raise SystemExit("application gateway host allowlist is not configured")
    api = create_gateway_authorization_app(host)
    server = create_mtls_server(
        api, host=bind, port=port, certificate=certificate,
        private_key=private_key, client_ca=client_ca,
        client_certificate_fingerprints=(set(host.certificates)
                                         | set(host.broker_certificates)))
    server.serve_forever()
    return 0


def _serve_host_lifecycle_core_control(instance_root: str | Path) -> int:
    from .host_lifecycle_gateway import create_host_lifecycle_core_control_server
    core_app = create_standalone_app(
        instance_root, acknowledge_plugin_state=False,
        synchronize_resource_registry_lifecycle=False,
        worker_mode=True, policy_snapshot_role=None,
        coordinate_deployments=True)
    settings = core_app.extensions.get("47flare.host_lifecycle.control")
    if not isinstance(settings, dict):
        raise SystemExit("host lifecycle control is not configured")
    server = create_host_lifecycle_core_control_server(settings)
    server.serve_forever()
    return 0


class _StandaloneBrokerCleanupPort:
    """Narrow plugin capability for bounded, host-mediated lease cleanup."""
    def __init__(self, client):
        self._client = client

    def cleanup_expired(self, *, limit=100):
        return self._client.cleanup_expired(limit=limit)


def _serve_sql_manager_signon_broker(instance_root: str | Path) -> int:
    from .application_gateway_signon_host import build_signon_broker
    core_app = create_standalone_app(instance_root, acknowledge_plugin_state=False,
                                     synchronize_resource_registry_lifecycle=False,
                                     worker_mode=True, policy_snapshot_role=None,
                                     coordinate_deployments=True)
    manager = None
    try:
        _broker_app, server, manager = build_signon_broker(instance_root, core_app)
        server.serve_forever()
        return 0
    finally:
        if manager is not None:
            manager.shutdown()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.standalone")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="initialize a private Core instance")
    init.add_argument("--instance-root", required=True)
    upgrade = commands.add_parser(
        "upgrade-client-schema", help="apply additive client activation and grant tables")
    upgrade.add_argument("--instance-root", required=True)
    serve = commands.add_parser("serve", help="serve Core on loopback only")
    serve.add_argument("--instance-root", required=True)
    serve.add_argument("--port", type=int, default=18770)
    gateway = commands.add_parser(
        "serve-application-gateway-host",
        help="serve the isolated Application Gateway API over mandatory mutual TLS")
    gateway.add_argument("--instance-root", required=True)
    gateway.add_argument("--bind", required=True)
    gateway.add_argument("--port", type=int, default=18771)
    gateway.add_argument("--certificate", required=True)
    gateway.add_argument("--private-key", required=True)
    gateway.add_argument("--client-ca", required=True)
    host_lifecycle_control = commands.add_parser(
        "serve-host-lifecycle-core-control",
        help="serve the separate Host Lifecycle callback API over mandatory mTLS")
    host_lifecycle_control.add_argument("--instance-root", required=True)
    signon = commands.add_parser(
        "serve-sql-manager-signon-broker",
        help="serve the approved SQL Manager signon broker on its private mTLS listener")
    signon.add_argument("--instance-root", required=True)
    args = parser.parse_args(argv)
    if args.command == "init":
        root = initialize_standalone_instance(args.instance_root)
        print(f"Standalone Core storage initialized: {root}")
        print("Bootstrap the first administrator with: python -m core.local_auth_admin bootstrap --database <instance-root>/standalone.sqlite3")
        return 0
    if args.command == "upgrade-client-schema":
        root = _absolute_instance_root(args.instance_root)
        config, _key = _load_instance(root)
        from .administration import AdministrationStore
        store = AdministrationStore(root / config["database"])
        store.initialize_schema()
        store.require_schema()
        print("Additive client activation and grant tables are ready.")
        return 0
    if args.command == "serve-application-gateway-host":
        return _serve_application_gateway_host(
            args.instance_root, args.bind, args.port, args.certificate,
            args.private_key, args.client_ca)
    if args.command == "serve-host-lifecycle-core-control":
        return _serve_host_lifecycle_core_control(args.instance_root)
    if args.command == "serve-sql-manager-signon-broker":
        return _serve_sql_manager_signon_broker(args.instance_root)
    return _serve(args.instance_root, args.port)


if __name__ == "__main__":
    raise SystemExit(main())
