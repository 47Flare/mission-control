"""Fixed Core allowlist and verified plugin distribution loaders.

Installed packages are selected by their distribution metadata and declared
entry point. A source checkout remains available as an explicit development
path, with the same fixed module-origin check; it is not described as an
installed or authenticated distribution.
"""
from __future__ import annotations

import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from pathlib import PurePosixPath
from types import MappingProxyType

from .contracts import PluginManifest
from .plugin_registry import PluginManifestError, manifest_from_mapping
from .plugin_distributions import (PluginDistributionError,
                                   canonicalize_name,
                                   load_verified_plugin,
                                   read_verified_manifest,
                                   resolve_installed_plugin)
from .plugins import PluginSource
from .resource_authorization import PluginResourceAuthorizationPolicy


# name, distribution, installed manifest, source manifest, entrypoint name,
# entrypoint value, installed module, source module, port keys, init flag.
_CATALOG = (
    ("filer", "47flare-filer-plugin", "filer_plugin/plugin.json",
     "filer_plugin/plugin.json", "filer", "filer_plugin:create_plugin",
     "filer_plugin", "filer_plugin", ("filer",), True),
    ("maily", "47flare-maily-plugin", "maily/plugin-manifest.json",
     "maily/plugin-manifest.json", "maily", "maily.plugin:create_plugin",
     "maily.plugin", "maily.plugin",
     ("core.plugin_storage", "core.account_context", "core.account_directory",
      "core.service_entitlements", "core.dns_resolver",
      "core.customer_storage"), True),
    ("sql-eler", "47flare-database-manager", "sql_eler/manifest.json",
     "plugins/sql_eler/manifest.json", "sql-eler", "sql_eler:create_plugin",
     "sql_eler", "plugins.sql_eler", ("sql-eler",), True),
    ("ticker", "47flare-ticker-plugin", "ticker_gateway/manifest.json",
     "ticker_gateway/manifest.json", "ticker", "ticker_gateway:create_plugin",
     "ticker_gateway", "ticker_gateway",
     ("core.plugin_storage", "core.account_context"), True),
    ("hosting", "47flare-hosting-plugin", "hosting_plugin/manifest.json",
     "hosting_plugin/manifest.json", "hosting", "hosting_plugin:create_plugin",
     "hosting_plugin", "hosting_plugin", ("hosting",), True),
)

# Static host-owned Resource Registry read scopes. A manifest can declare a
# resource type but cannot grant its own Core read access. Keep the scope exact
# to the trusted consumer and its declared resource types.
_RESOURCE_READ_TYPES = {
    "maily": ("maily.domain", "maily.mailbox"),
}
_RESOURCE_READ_RELATIONS = {}

_SOURCE_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class PluginDistributionSpec:
    """Host-owned approval for one optional installed plugin distribution.

    A plugin package cannot register its own spec. The application owner must
    supply this declarative approval at composition time. It extends the
    existing verified loader; it does not discover arbitrary entry points.
    """

    name: str
    distribution_name: str
    entry_point_name: str
    entry_point_value: str
    module_name: str
    manifest_path: str
    port_keys: tuple[str, ...] = ()
    initialize_on_startup: bool = True
    resource_read_types: tuple[str, ...] = ()
    resource_read_relations: tuple[str, ...] = ()
    # Host-owned administrative policies. These are deliberately separate
    # from the plugin manifest and are never inferred from plugin declarations.
    resource_authorization_policies: tuple[PluginResourceAuthorizationPolicy, ...] = ()
    # Explicit event-level approvals for new notification delivery semantics.
    # Each entry binds a manifest event to the host-approved guard and audience.
    notification_event_approvals: Mapping[str, Mapping[str, str]] | None = None
    # Explicit, private host binding from a declared service to a dedicated
    # platform account. Never sourced from the manifest or request parameters.
    platform_contexts: Mapping[str, str] | None = None
    # Optional action catalog is a host kill switch and exact ID/version map.
    assistant_action_catalog_enabled: bool = False
    assistant_action_approvals: Mapping[str, str] | None = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not re.fullmatch(
                r"[a-z][a-z0-9-]{0,62}", self.name):
            raise ValueError("plugin distribution spec has an invalid plugin ID")
        if (not isinstance(self.distribution_name, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*",
                                    self.distribution_name)):
            raise ValueError("plugin distribution spec has an invalid distribution name")
        if self.entry_point_name != self.name:
            raise ValueError("plugin distribution spec entry point name must equal plugin ID")
        if (not isinstance(self.module_name, str)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*",
                                    self.module_name)):
            raise ValueError("plugin distribution spec has an invalid module name")
        if not isinstance(self.entry_point_value, str):
            raise ValueError("plugin distribution spec has an invalid entry point")
        match = re.fullmatch(
            r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*):"
            r"([A-Za-z_][A-Za-z0-9_]*)", self.entry_point_value)
        if (match is None or match.group(1) != self.module_name
                or not isinstance(self.entry_point_name, str)):
            raise ValueError("plugin distribution spec entry point/module mismatch")
        path = PurePosixPath(self.manifest_path) if isinstance(self.manifest_path, str) else None
        if (path is None or path.is_absolute() or not path.parts
                or ".." in path.parts or "\\" in self.manifest_path
                or ":" in self.manifest_path
                or not self.manifest_path.endswith(".json")
                or path.parts[0] != self.module_name.split(".", 1)[0]):
            raise ValueError("plugin distribution spec has an unsafe manifest path")
        if (not isinstance(self.port_keys, tuple)
                or any(not isinstance(key, str) or not key for key in self.port_keys)
                or len(set(self.port_keys)) != len(self.port_keys)):
            raise ValueError("plugin distribution spec has invalid host capability keys")
        if (not isinstance(self.resource_read_types, tuple)
                or any(not isinstance(item, str) or not re.fullmatch(
                    r"[a-z][a-z0-9_.-]{0,79}", item)
                       for item in self.resource_read_types)
                or len(set(self.resource_read_types)) != len(self.resource_read_types)):
            raise ValueError("plugin distribution spec has invalid resource read scope")
        if (not isinstance(self.resource_read_relations, tuple)
                or any(not isinstance(item, str) or not re.fullmatch(
                    r"[a-z][a-z0-9_.-]{0,79}", item)
                       for item in self.resource_read_relations)
                or len(set(self.resource_read_relations)) != len(self.resource_read_relations)):
            raise ValueError("plugin distribution spec has invalid resource relation scope")
        if (not isinstance(self.resource_authorization_policies, tuple)
                or any(not isinstance(policy, PluginResourceAuthorizationPolicy)
                       or policy.plugin_id != self.name
                       for policy in self.resource_authorization_policies)):
            raise ValueError("plugin distribution spec has invalid resource authorization policy")
        policy_keys = [(policy.service_key, policy.resource_type)
                       for policy in self.resource_authorization_policies]
        if len(set(policy_keys)) != len(policy_keys):
            raise ValueError("plugin distribution spec has duplicate resource authorization policy")
        approvals = {} if self.notification_event_approvals is None else self.notification_event_approvals
        if (not isinstance(approvals, Mapping) or len(approvals) > 100
                or any(not isinstance(event, str)
                       or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,119}", event)
                       or not isinstance(policy, Mapping)
                or set(policy) != {"delivery_guard", "admin_recipients", "resource_type"}
                       or not isinstance(policy.get("delivery_guard"), str)
                       or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,119}", policy["delivery_guard"])
                       or policy.get("admin_recipients") not in {"none", "active_superadmins"}
                       or not isinstance(policy.get("resource_type"), str)
                       or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", policy["resource_type"])
                       for event, policy in approvals.items())):
            raise ValueError("plugin distribution spec has invalid notification approvals")
        if approvals and "core.events" not in self.port_keys:
            raise ValueError("notification approvals require the core.events capability")
        object.__setattr__(self, "notification_event_approvals", MappingProxyType({
            event: MappingProxyType(dict(policy)) for event, policy in approvals.items()}))
        contexts = {} if self.platform_contexts is None else self.platform_contexts
        if (not isinstance(contexts, Mapping) or len(contexts) > 16
                or any(not isinstance(key, str)
                       or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,63}", key)
                       or not isinstance(value, str)
                       or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value)
                       for key, value in contexts.items())):
            raise ValueError("plugin distribution spec has invalid platform contexts")
        if contexts and "core.platform_context" not in self.port_keys:
            raise ValueError("plugin platform context lacks host capability approval")
        object.__setattr__(self, "platform_contexts", MappingProxyType(dict(contexts)))
        action_approvals = ({} if self.assistant_action_approvals is None
                            else self.assistant_action_approvals)
        if (type(self.assistant_action_catalog_enabled) is not bool
                or not isinstance(action_approvals, Mapping) or len(action_approvals) > 64
                or any(not isinstance(action_id, str)
                       or not re.fullmatch(
                           r"[a-z][a-z0-9-]{0,62}\.[a-z][a-z0-9_.-]{0,127}", action_id)
                       or not action_id.startswith(self.name + ".")
                       or not isinstance(version, str)
                       or not re.fullmatch(r"\d+\.\d+\.\d+", version)
                       for action_id, version in action_approvals.items())):
            raise ValueError("plugin distribution spec has invalid assistant action approvals")
        object.__setattr__(self, "assistant_action_approvals",
                           MappingProxyType(dict(action_approvals)))
        if type(self.initialize_on_startup) is not bool:
            raise ValueError("plugin distribution spec lifecycle flag must be boolean")


def _additional_spec_source(spec):
    verified = resolve_installed_plugin(
        distribution_name=spec.distribution_name,
        entry_point_name=spec.entry_point_name,
        entry_point_value=spec.entry_point_value,
        module_name=spec.module_name,
        manifest_path=spec.manifest_path,
    )
    data = read_verified_manifest(verified)
    manifest = _manifest_for_source(data, spec.name, spec.entry_point_value)
    if manifest is None:
        raise PluginDistributionError("approved plugin manifest does not match its host specification")
    approved_actions = _approved_assistant_action_ids(spec, manifest)
    declared_resource_types = {item["id"] for item in manifest.resource_types}
    if not set(spec.platform_contexts).issubset(set(manifest.services)):
        raise PluginDistributionError(
            "host platform context references an undeclared plugin service")
    for policy in spec.resource_authorization_policies:
        if (policy.service_key not in manifest.services
                or policy.resource_type not in declared_resource_types
                or any(operation.permission not in manifest.permissions
                       or not set(operation.required_permissions).issubset(
                           set(manifest.permissions))
                       for operation in policy.operations.values())):
            raise PluginDistributionError(
                "host resource authorization policy exceeds the approved plugin manifest")
    manifest_notifications = {
        item["event"]: item for item in getattr(manifest, "notification_events", ())}
    requires_explicit_approval = {
        event for event, declaration in manifest_notifications.items()
        if declaration.get("delivery_guard") is not None
        or declaration.get("admin_recipients") is not None
    }
    if not requires_explicit_approval.issubset(set(spec.notification_event_approvals)):
        raise PluginDistributionError(
            "notification delivery semantics lack host approval")
    for event, approval in spec.notification_event_approvals.items():
        declaration = manifest_notifications.get(event)
        if (declaration is None
                or declaration.get("delivery_guard") != approval["delivery_guard"]
                or declaration.get("admin_recipients") != approval["admin_recipients"]
                or declaration.get("resource_type") != approval["resource_type"]):
            raise PluginDistributionError(
                "host notification approval exceeds the plugin manifest")
    return PluginSource(
        manifest=manifest,
        loader=lambda: load_verified_plugin(resolve_installed_plugin(
            distribution_name=spec.distribution_name,
            entry_point_name=spec.entry_point_name,
            entry_point_value=spec.entry_point_value,
            module_name=spec.module_name,
            manifest_path=spec.manifest_path,
        )),
        port_keys=spec.port_keys,
        initialize_on_startup=spec.initialize_on_startup,
        resource_read_types=spec.resource_read_types,
        resource_read_relations=spec.resource_read_relations,
        platform_contexts=spec.platform_contexts,
        notification_event_approvals=spec.notification_event_approvals,
        approved_assistant_actions=approved_actions,
    )


def _approved_assistant_action_ids(spec, manifest) -> tuple[str, ...]:
    declared_actions = {
        f"{spec.name}.{item['id']}": item["version"]
        for item in manifest.assistant_actions
    }
    if not set(spec.assistant_action_approvals).issubset(declared_actions):
        raise PluginDistributionError(
            "host assistant action approval exceeds the approved plugin manifest")
    if not spec.assistant_action_catalog_enabled:
        return ()
    return tuple(sorted(
        action_id[len(spec.name) + 1:]
        for action_id, version in spec.assistant_action_approvals.items()
        if declared_actions[action_id] == version
    ))


def _source_loader(module_name, factory_name, expected_file, source_root):
    """Load the trusted checkout module only if import resolution matches it."""
    def load():
        import importlib
        import importlib.machinery
        import os

        top_level = module_name.split(".", 1)[0]
        expected_path = Path(expected_file).resolve()
        if not expected_path.is_file():
            raise PluginDistributionError("trusted source package is absent")
        found = set()
        for raw_entry in sys.path:
            root = Path(raw_entry or os.getcwd())
            if not root.is_dir():
                continue
            spec = importlib.machinery.PathFinder.find_spec(top_level, [str(root.resolve())])
            if spec is None:
                continue
            if spec.submodule_search_locations:
                found.update(Path(item).resolve() for item in spec.submodule_search_locations)
            elif spec.origin:
                found.add(Path(spec.origin).resolve())
        expected_top = Path(source_root).resolve() / top_level
        if not expected_top.is_dir() or found != {expected_top.resolve()}:
            raise PluginDistributionError("trusted source package is shadowed or duplicated")
        spec = importlib.util.find_spec(module_name)
        if spec is None or not spec.origin or Path(spec.origin).resolve() != expected_path:
            raise PluginDistributionError("loaded source module is outside the trusted checkout")
        module = importlib.import_module(module_name)
        if Path(module.__spec__.origin).resolve() != expected_path:
            raise PluginDistributionError("source module origin changed during import")
        factory = getattr(module, factory_name, None)
        if not callable(factory):
            raise PluginDistributionError("trusted plugin factory is missing")
        return factory()
    return load


def _distribution_loader(specification):
    def load():
        verified = resolve_installed_plugin(
            distribution_name=specification[1],
            entry_point_name=specification[4],
            entry_point_value=specification[5],
            module_name=specification[6],
            manifest_path=specification[2],
        )
        return load_verified_plugin(verified)
    return load


def _manifest_for_source(data, expected_name, expected_entrypoint):
    if not isinstance(data, dict) or data.get("name") != expected_name:
        return None
    if data.get("entrypoint") != expected_entrypoint:
        return None
    try:
        manifest = manifest_from_mapping(data)
    except PluginManifestError:
        return None
    return manifest if manifest.name == expected_name else None


def core_plugin_sources(*, package_root=None, allow_source_tree=False,
                        additional_plugin_specs=()):
    """Return only allowlisted sources whose metadata and loader agree.

    ``package_root`` is a test-only source manifest override. Source-tree
    fallback is disabled unless the host explicitly opts into development mode.
    Installed mode requires a unique distribution, RECORD-listed files, and a
    declared Core entrypoint.
    """
    sources = []
    specs = tuple(additional_plugin_specs)
    if any(not isinstance(spec, PluginDistributionSpec) for spec in specs):
        raise TypeError("additional plugin sources require host-owned PluginDistributionSpec values")
    static_names = {item[0] for item in _CATALOG}
    static_distributions = {canonicalize_name(item[1]) for item in _CATALOG}
    static_module_roots = {item[6].split(".", 1)[0] for item in _CATALOG}
    extra_names = [spec.name for spec in specs]
    extra_distributions = [canonicalize_name(spec.distribution_name) for spec in specs]
    extra_module_roots = [spec.module_name.split(".", 1)[0] for spec in specs]
    if (len(set(extra_names)) != len(extra_names)
            or len(set(extra_distributions)) != len(extra_distributions)
            or len(set(extra_module_roots)) != len(extra_module_roots)
            or static_names.intersection(extra_names)
            or static_distributions.intersection(extra_distributions)
            or static_module_roots.intersection(extra_module_roots)):
        raise ValueError(
            "additional plugin specs contain duplicate or reserved plugin, distribution, or module identity")
    for item in _CATALOG:
        (name, dist_name, installed_manifest, source_manifest, ep_name,
         ep_value, module_name, source_module_name, port_keys,
         initialize_on_startup) = item
        if package_root is not None:
            manifest_file = Path(package_root).joinpath(*source_manifest.split("/"))
            try:
                data = json.loads(manifest_file.read_text(encoding="utf-8"))
            except (FileNotFoundError, OSError, ValueError):
                continue
            module_file = Path(package_root).joinpath(*source_module_name.split("."))
            module_file = module_file / "__init__.py" if module_file.is_dir() else module_file.with_suffix(".py")
            loader = _source_loader(source_module_name, "create_plugin", module_file, package_root)
        else:
            try:
                verified = resolve_installed_plugin(
                    distribution_name=dist_name,
                    entry_point_name=ep_name,
                    entry_point_value=ep_value,
                    module_name=module_name,
                    manifest_path=installed_manifest,
                )
            except PluginDistributionError as exc:
                # A present but invalid distribution must not fall back to code
                # from the checkout or another sys.path location.
                if not str(exc).startswith("plugin distribution is missing:"):
                    continue
                if not allow_source_tree:
                    continue
                manifest_file = _SOURCE_ROOT.joinpath(*source_manifest.split("/"))
                try:
                    data = json.loads(manifest_file.read_text(encoding="utf-8"))
                except (FileNotFoundError, OSError, ValueError):
                    continue
                module_file = _SOURCE_ROOT.joinpath(*source_module_name.split("."))
                module_file = module_file / "__init__.py" if module_file.is_dir() else module_file.with_suffix(".py")
                loader = _source_loader(source_module_name, "create_plugin", module_file, _SOURCE_ROOT)
            else:
                try:
                    data = read_verified_manifest(verified)
                except PluginDistributionError:
                    continue
                loader = _distribution_loader(item)

        manifest = _manifest_for_source(data, name, ep_value)
        if manifest is None:
            continue
        sources.append(PluginSource(
            manifest=manifest,
            loader=loader,
            port_keys=port_keys,
            initialize_on_startup=initialize_on_startup,
            resource_read_types=_RESOURCE_READ_TYPES.get(name, ()),
            resource_read_relations=_RESOURCE_READ_RELATIONS.get(name, ()),
        ))
    for spec in specs:
        try:
            source = _additional_spec_source(spec)
        except PluginDistributionError:
            # A missing or invalid optional installation is not imported and
            # does not prevent the Core source catalog from being composed.
            continue
        if any(existing.manifest.name == source.manifest.name for existing in sources):
            raise ValueError("additional plugin spec duplicates a discovered plugin ID")
        sources.append(source)
    return tuple(sources)


def activity_plugin_source(*, package_root=None, allow_source_tree=False):
    """Build the legacy Activity source through the same provenance checks."""
    spec = (
        "legacy-activity", "47flare-legacy-activity-plugin",
        "activity_plugin/manifest.json", "activity_plugin/manifest.json",
        "legacy-activity", "activity_plugin:create_plugin",
        "activity_plugin", ("legacy-activity",), True,
    )
    name, dist_name, installed_manifest, source_manifest, ep_name, ep_value, module_name, port_keys, initialize = spec
    expected_dependencies = ("legacy-core-foundation", "legacy-hosting", "legacy-servers")
    if package_root is not None:
        manifest_file = Path(package_root).joinpath(*source_manifest.split("/"))
        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError, ValueError):
            return None
        module_file = Path(package_root) / "activity_plugin" / "__init__.py"
        loader = _source_loader(module_name, "create_plugin", module_file, package_root)
    else:
        try:
            verified = resolve_installed_plugin(
                distribution_name=dist_name, entry_point_name=ep_name,
                entry_point_value=ep_value, module_name=module_name,
                manifest_path=installed_manifest,
            )
        except PluginDistributionError as exc:
            if not str(exc).startswith("plugin distribution is missing:"):
                return None
            if not allow_source_tree:
                return None
            manifest_file = _SOURCE_ROOT.joinpath(*source_manifest.split("/"))
            try:
                data = json.loads(manifest_file.read_text(encoding="utf-8"))
            except (FileNotFoundError, OSError, ValueError):
                return None
            module_file = _SOURCE_ROOT / "activity_plugin" / "__init__.py"
            loader = _source_loader(module_name, "create_plugin", module_file, _SOURCE_ROOT)
        else:
            try:
                data = read_verified_manifest(verified)
            except PluginDistributionError:
                return None
            loader = _distribution_loader(spec)

    manifest = _manifest_for_source(data, name, ep_value)
    if manifest is None or manifest.dependencies != expected_dependencies:
        return None
    return PluginSource(manifest=manifest, loader=loader, port_keys=port_keys,
                        initialize_on_startup=initialize)


TRUSTED_CORE_PLUGINS = frozenset(item[0] for item in _CATALOG)
