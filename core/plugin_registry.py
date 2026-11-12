"""Validated metadata contract for host-approved Core plugin sources.

The registry describes integrations; it never discovers or imports code. The
host must provide PluginSource objects from the existing verified allowlist.
"""
from __future__ import annotations

from collections.abc import Mapping
import re
from types import MappingProxyType

from .configuration import ConfigurationError, ConfigurationSchema
from .contracts import PluginManifest
from .plugins import PluginSource


_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}\Z")
_CAPABILITY = re.compile(r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*\Z")
_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,79}\Z")
_RESOURCE_TYPE = re.compile(r"[a-z][a-z0-9_-]{0,62}\Z")
_EVENT_TYPE = re.compile(r"(?:core|[a-z][a-z0-9-]{0,62})(?:\.[a-z][a-z0-9_-]{0,62}){1,5}\Z")


class PluginManifestError(ValueError):
    """Manifest metadata is invalid or outside the host contract."""


def _string_list(value, label, *, pattern=_KEY, maximum=100):
    if not isinstance(value, list) or len(value) > maximum:
        raise PluginManifestError(f"invalid {label}")
    normalized = []
    for item in value:
        if not isinstance(item, str) or pattern.fullmatch(item) is None:
            raise PluginManifestError(f"invalid {label}")
        if item not in normalized:
            normalized.append(item)
    return tuple(normalized)


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def manifest_from_mapping(data: Mapping) -> PluginManifest:
    """Parse all advertised integration points; absent/empty permissions are valid."""
    if not isinstance(data, Mapping):
        raise PluginManifestError("manifest must be an object")
    name, version, entrypoint = data.get("name"), data.get("version"), data.get("entrypoint")
    api_min, api_max = data.get("api_min"), data.get("api_max")
    if (not isinstance(name, str) or _ID.fullmatch(name) is None
            or not isinstance(version, str) or _VERSION.fullmatch(version) is None
            or not isinstance(entrypoint, str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*", entrypoint)
            or not isinstance(api_min, str) or _VERSION.fullmatch(api_min) is None
            or not isinstance(api_max, str) or _VERSION.fullmatch(api_max) is None):
        raise PluginManifestError("invalid plugin identity or compatibility")
    dependencies = _string_list(data.get("dependencies", []), "dependencies", pattern=_ID)
    features = _string_list(data.get("features", []), "features")
    permissions = _string_list(data.get("permissions", []), "permissions", pattern=_CAPABILITY)
    if any(value.startswith(("admin:", "core:")) for value in permissions):
        raise PluginManifestError("plugin cannot declare reserved Core permissions")
    services = _string_list(data.get("services", []), "services")
    raw_service_entitlements = data.get("service_entitlements", {})
    if not isinstance(raw_service_entitlements, Mapping):
        raise PluginManifestError("invalid service entitlements")
    service_entitlements = {}
    for service_type, declarations in raw_service_entitlements.items():
        if (not isinstance(service_type, str) or service_type not in services
                or not isinstance(declarations, list) or len(declarations) > 100):
            raise PluginManifestError("invalid service entitlements")
        normalized = []
        for item in declarations:
            if not isinstance(item, Mapping) or set(item) != {"capability", "resource_type"}:
                raise PluginManifestError("invalid service entitlement")
            capability, resource_type = item["capability"], item["resource_type"]
            if (not isinstance(capability, str) or capability not in permissions
                    or not isinstance(resource_type, str)
                    or (resource_type != "*" and _RESOURCE_TYPE.fullmatch(resource_type) is None)):
                raise PluginManifestError("service entitlement must use a declared permission and resource type")
            pair = (capability, resource_type)
            if pair not in normalized:
                normalized.append(pair)
        service_entitlements[service_type] = tuple(normalized)
    schema_version = data.get("configuration_schema_version")
    raw_schema = data.get("configuration_schema")
    configuration_schema = None
    schema_keys = None
    if schema_version is not None or raw_schema is not None:
        if type(schema_version) is not int or not isinstance(raw_schema, Mapping):
            raise PluginManifestError("typed configuration schema is incomplete")
        try:
            parsed_schema = ConfigurationSchema.from_mapping(name, schema_version, raw_schema)
        except (ConfigurationError, TypeError, ValueError) as exc:
            raise PluginManifestError("typed configuration schema is invalid") from exc
        schema_keys = tuple(field.key for field in parsed_schema.fields)
        configuration_schema = _freeze({
            "version": parsed_schema.version,
            "fields": _plain(raw_schema["fields"]),
        })
    raw_configuration = data.get("configuration", list(schema_keys or ()))
    if isinstance(raw_configuration, Mapping):
        # Older manifests describe setting schemas as a mapping. The registry
        # advertises only safe key names; values remain host-only metadata.
        raw_configuration = list(raw_configuration)
    configuration = _string_list(raw_configuration, "configuration")
    if schema_keys is not None and set(configuration) != set(schema_keys):
        raise PluginManifestError("configuration keys must match the typed schema")
    email_integrations = _string_list(data.get("email_integrations", []), "email integrations")
    raw_event_types = data.get("event_types", [])
    raw_subscriptions = data.get("event_subscriptions", [])
    for label, values in (("event types", raw_event_types),
                          ("event subscriptions", raw_subscriptions)):
        if (not isinstance(values, list) or len(values) > 100
                or any(not isinstance(event_type, str)
                       or _EVENT_TYPE.fullmatch(event_type) is None
                       for event_type in values)
                or len(set(values)) != len(values)):
            raise PluginManifestError(f"invalid {label}")
    event_types = tuple(raw_event_types)
    event_subscriptions = tuple(raw_subscriptions)
    if any(not event_type.startswith(name + ".") for event_type in event_types):
        raise PluginManifestError("plugin event types must use the plugin namespace")
    ai_actions = _string_list(data.get("ai_actions", []), "AI actions")
    navigation = data.get("navigation", [])
    if not isinstance(navigation, list) or len(navigation) > 100:
        raise PluginManifestError("invalid navigation")
    normalized_navigation = []
    seen = set()
    for item in navigation:
        if not isinstance(item, Mapping) or set(item) != {"key", "path", "label", "permission"}:
            raise PluginManifestError("invalid navigation entry")
        key, path, label, permission = item["key"], item["path"], item["label"], item["permission"]
        if (not isinstance(key, str) or _KEY.fullmatch(key) is None or key in seen
                or not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/")
                or not isinstance(label, Mapping) or set(label) != {"pt", "en"}
                or any(not isinstance(label[lang], str) or not label[lang].strip() or len(label[lang]) > 100
                       for lang in ("pt", "en"))
                or permission is not None and (not isinstance(permission, str)
                                                or _CAPABILITY.fullmatch(permission) is None)
                or permission is not None and permission not in permissions):
            raise PluginManifestError("invalid navigation entry")
        seen.add(key)
        normalized_navigation.append({"key": key, "path": path,
                                      "label": {"pt": label["pt"], "en": label["en"]},
                                      "permission": permission})
    return PluginManifest(
        name=name, version=version, entrypoint=entrypoint,
        api_min=api_min, api_max=api_max, dependencies=dependencies,
        features=features, permissions=permissions, services=services,
        service_entitlements=_freeze(service_entitlements),
        navigation=tuple(normalized_navigation), configuration=configuration,
        configuration_schema_version=schema_version,
        configuration_schema=configuration_schema,
        email_integrations=email_integrations, ai_actions=ai_actions,
        event_types=event_types,
        event_subscriptions=event_subscriptions,
        integration_contract=any(key in data for key in (
            "features", "permissions", "services", "navigation", "configuration",
            "configuration_schema_version", "configuration_schema",
            "email_integrations", "event_types", "event_subscriptions", "ai_actions",
            "service_entitlements")))


class PluginRegistry:
    """Read-only projection of verified host-owned sources and live manager state."""

    def __init__(self, sources):
        if not isinstance(sources, (tuple, list)) or any(
                not isinstance(source, PluginSource) for source in sources):
            raise PluginManifestError("registry requires host-approved plugin sources")
        self._sources = {}
        for source in sources:
            manifest = source.manifest
            parsed = manifest_from_mapping({
                "name": manifest.name, "version": manifest.version,
                "entrypoint": manifest.entrypoint, "api_min": manifest.api_min,
                "api_max": manifest.api_max,
                "dependencies": list(manifest.dependencies),
                "features": list(manifest.features),
                "permissions": list(manifest.permissions),
                "services": list(manifest.services),
                "service_entitlements": {
                    service_type: [{"capability": capability, "resource_type": resource_type}
                                   for capability, resource_type in declarations]
                    for service_type, declarations in manifest.service_entitlements.items()},
                "navigation": list(manifest.navigation),
                "configuration": list(manifest.configuration),
                "configuration_schema_version": manifest.configuration_schema_version,
                "configuration_schema": (_plain(manifest.configuration_schema)
                                          if manifest.configuration_schema is not None else None),
                "email_integrations": list(manifest.email_integrations),
                "event_types": list(manifest.event_types),
                "event_subscriptions": list(manifest.event_subscriptions),
                "ai_actions": list(manifest.ai_actions),
            "integration_contract": manifest.integration_contract,
            })
            if parsed.name in self._sources:
                raise PluginManifestError("duplicate plugin ID")
            # Retain the validated, normalized immutable manifest. Keeping the
            # caller's original object would let later mutation change advertised
            # permissions or service entitlements after validation.
            self._sources[parsed.name] = PluginSource(
                parsed, source.loader, tuple(source.port_keys), source.initialize_on_startup)

    def describe(self, plugin_id, *, state):
        source = self._sources.get(plugin_id)
        if source is None:
            return None
        manifest = source.manifest
        return {
            "id": manifest.name, "version": manifest.version,
            "compatibility": {"api_min": manifest.api_min, "api_max": manifest.api_max},
            "features": manifest.features, "permissions": manifest.permissions,
            "services": manifest.services, "navigation": manifest.navigation,
            "service_entitlements": _plain(manifest.service_entitlements),
            "configuration": manifest.configuration,
            "configuration_schema_version": manifest.configuration_schema_version,
            "configuration_schema": (_plain(manifest.configuration_schema)
                                      if manifest.configuration_schema is not None else None),
            "email_integrations": manifest.email_integrations,
            "event_types": manifest.event_types,
            "event_subscriptions": manifest.event_subscriptions,
            "ai_actions": manifest.ai_actions,
            "state": state,
        }

    def active(self, manager):
        """Return active plugin descriptions only; absent/failed plugins expose no rights."""
        rows = []
        for plugin_id in sorted(self._sources):
            state = manager.states.get(plugin_id, "missing")
            if state == "enabled":
                rows.append(self.describe(plugin_id, state=state))
        return tuple(rows)

    def service_entitlements(self, plugin_id, service_type, manager):
        """Resolve declarations only while their host-approved plugin is enabled."""
        source = self._sources.get(plugin_id)
        if source is None or manager is None or manager.states.get(plugin_id) != "enabled":
            return ()
        return source.manifest.service_entitlements.get(service_type, ())

    def settings_schemas_for_enabled(self, manager):
        """Return typed schemas only for enabled, host-approved plugin sources.

        This is a read-only projection. It neither registers schemas in a
        settings store nor loads plugin code; hosts must explicitly approve
        schema registration/migration before settings become writable.
        """
        states = getattr(manager, "states", None)
        if not isinstance(states, Mapping):
            raise PluginManifestError("plugin manager state is unavailable")
        enabled = {plugin_id for plugin_id, state in states.items() if state == "enabled"}
        if any(plugin_id not in self._sources for plugin_id in enabled):
            raise PluginManifestError("enabled plugin is not in the host-approved registry")
        schemas = {}
        for plugin_id in sorted(enabled):
            manifest = self._sources[plugin_id].manifest
            if manifest.configuration_schema is None:
                continue
            try:
                schema = ConfigurationSchema.from_mapping(
                    plugin_id, manifest.configuration_schema_version,
                    _plain(manifest.configuration_schema))
            except (ConfigurationError, TypeError, ValueError) as exc:
                raise PluginManifestError("approved plugin settings schema is invalid") from exc
            schemas[plugin_id] = schema
        return MappingProxyType(schemas)

    def event_subscriptions_for_enabled(self, manager):
        """Project event declarations only for enabled host-approved sources."""
        states = getattr(manager, "states", None)
        if not isinstance(states, Mapping):
            raise PluginManifestError("plugin manager state is unavailable")
        enabled = {plugin_id for plugin_id, state in states.items() if state == "enabled"}
        if any(plugin_id not in self._sources for plugin_id in enabled):
            raise PluginManifestError("enabled plugin is not in the host-approved registry")
        return MappingProxyType({plugin_id: self._sources[plugin_id].manifest.event_subscriptions
                                 for plugin_id in sorted(enabled)
                                 if self._sources[plugin_id].manifest.event_subscriptions})
