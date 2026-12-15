"""Validated metadata contract for host-approved Core plugin sources.

The registry describes integrations; it never discovers or imports code. The
host must provide PluginSource objects from the existing verified allowlist.
"""
from __future__ import annotations

from collections.abc import Mapping
import re

from .contracts import PluginManifest
from .plugins import PluginSource
from .assistant_actions import parse_assistant_action
from .plugin_configuration import validate_configuration_schema


_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}\Z")
_CAPABILITY = re.compile(r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*\Z")
_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,79}\Z")
_METADATA_KEY = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_RESOURCE_SCALARS = frozenset({"string", "integer", "boolean"})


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
    raw_configuration = data.get("configuration", [])
    if isinstance(raw_configuration, Mapping):
        # Older manifests describe setting schemas as a mapping. The registry
        # advertises only safe key names; values remain host-only metadata.
        raw_configuration = list(raw_configuration)
    configuration = _string_list(raw_configuration, "configuration")
    try:
        configuration_schema = validate_configuration_schema(
            data.get("configuration_schema", []), legacy_keys=configuration,
            plugin_id=name)
    except (TypeError, ValueError) as exc:
        raise PluginManifestError("invalid plugin configuration schema") from exc
    email_integrations = _string_list(data.get("email_integrations", []), "email integrations")
    email_templates = _string_list(data.get("email_templates", []), "email templates")
    events = _string_list(data.get("events", []), "events")
    raw_notification_events = data.get("notification_events", [])
    if not isinstance(raw_notification_events, list) or len(raw_notification_events) > 100:
        raise PluginManifestError("invalid notification events")
    notification_events = []
    seen_notification_events = set()
    for item in raw_notification_events:
        required_notification_fields = {"event", "permission", "service_key", "severity", "title", "body_fields",
                                        "channels", "suppression_field", "resource_field"}
        notification_fields = (set(item) if isinstance(item, Mapping) else set())
        optional_notification_fields = {"body_field_types", "required_body_fields"}
        raw_field_types = item.get("body_field_types", {}) if isinstance(item, Mapping) else {}
        if (not isinstance(item, Mapping)
                or not required_notification_fields <= notification_fields
                or notification_fields - required_notification_fields - optional_notification_fields
                    - {"delivery_guard", "admin_recipients", "resource_type"}
                or item.get("event") not in events
                or item.get("event") in seen_notification_events
                or item.get("permission") not in permissions
                or not isinstance(item.get("service_key"), str)
                or item["service_key"] not in services
                or item.get("severity") not in {"info", "success", "warning", "critical"}
                or not isinstance(item.get("title"), Mapping)
                or set(item["title"]) != {"pt", "en"}
                or any(not isinstance(item["title"][lang], str)
                       or not item["title"][lang].strip() or len(item["title"][lang]) > 120
                       for lang in ("pt", "en"))
                or not isinstance(item.get("body_fields"), list)
                or len(item["body_fields"]) > 16
                or any(not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key)
                       for key in item["body_fields"])
                or not isinstance(item.get("required_body_fields", []), list)
                or any(not isinstance(key, str) or key not in item.get("body_fields", [])
                       for key in item.get("required_body_fields", []))
                or len(set(item.get("required_body_fields", []))) != len(item.get("required_body_fields", []))
                or set(item.get("required_body_fields", [])) - set(item.get("body_fields", []))
                or not isinstance(raw_field_types, Mapping)
                or set(raw_field_types) - set(item.get("body_fields", []))
                or (bool(raw_field_types) and set(raw_field_types) != set(item.get("body_fields", [])))
                or any(not isinstance(key, str) or not isinstance(value, str)
                       or value not in {"string", "integer", "number", "boolean"}
                       for key, value in raw_field_types.items())
                or not isinstance(item.get("channels"), list)
                or not item["channels"] or len(item["channels"]) > 2
                or len(set(item["channels"])) != len(item["channels"])
                or any(channel not in {"in_app", "email"} for channel in item["channels"])
                or not isinstance(item.get("suppression_field"), str)
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item["suppression_field"])
                or not isinstance(item.get("resource_field"), str)
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item["resource_field"])
                or ("delivery_guard" in item and (
                    not isinstance(item["delivery_guard"], str)
                    or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,119}", item["delivery_guard"])))
                or ("admin_recipients" in item
                    and item["admin_recipients"] not in {"none", "active_superadmins"})
                or ("resource_type" in item and (
                    not isinstance(item["resource_type"], str)
                    or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", item["resource_type"])))
                or ("delivery_guard" in item and "resource_type" not in item)):
            raise PluginManifestError("invalid notification event declaration")
        normalized_notification = {
            "event": item["event"], "permission": item["permission"],
            "service_key": item["service_key"],
            "severity": item["severity"], "title": dict(item["title"]),
            "body_fields": tuple(item["body_fields"]), "channels": tuple(item["channels"]),
            "required_body_fields": tuple(item.get("required_body_fields", ())),
            "body_field_types": dict(raw_field_types),
            "suppression_field": item["suppression_field"],
            "resource_field": item["resource_field"],
        }
        for optional in ("delivery_guard", "admin_recipients", "resource_type"):
            if optional in item:
                normalized_notification[optional] = item[optional]
        notification_events.append(normalized_notification)
        seen_notification_events.add(item["event"])
    raw_tasks = data.get("periodic_tasks", [])
    if not isinstance(raw_tasks, list) or len(raw_tasks) > 50:
        raise PluginManifestError("invalid periodic tasks")
    periodic_tasks = []
    seen_tasks = set()
    for item in raw_tasks:
        if (not isinstance(item, Mapping)
                or set(item) != {"id", "interval_seconds", "timeout_seconds"}
                or not isinstance(item.get("id"), str)
                or _KEY.fullmatch(item["id"]) is None or item["id"] in seen_tasks
                or type(item.get("interval_seconds")) is not int
                or not 10 <= item["interval_seconds"] <= 86400
                or type(item.get("timeout_seconds")) is not int
                or not 1 <= item["timeout_seconds"] <= min(3600, item["interval_seconds"])):
            raise PluginManifestError("invalid periodic task declaration")
        seen_tasks.add(item["id"])
        periodic_tasks.append(dict(item))
    ai_actions = _string_list(data.get("ai_actions", []), "AI actions")
    raw_assistant_actions = data.get("assistant_actions", [])
    if not isinstance(raw_assistant_actions, list) or len(raw_assistant_actions) > 100:
        raise PluginManifestError("invalid assistant actions")
    assistant_actions = []
    raw_resource_registry = data.get("resource_registry")
    if raw_resource_registry is None:
        resource_registry_version = None
        raw_resource_types, raw_resource_relations = [], []
    elif (not isinstance(raw_resource_registry, Mapping)
          or set(raw_resource_registry) != {"version", "types", "relations"}
          or type(raw_resource_registry.get("version")) is not int
          or raw_resource_registry["version"] != 1):
        raise PluginManifestError("invalid resource registry contract version")
    else:
        resource_registry_version = raw_resource_registry["version"]
        raw_resource_types = raw_resource_registry["types"]
        raw_resource_relations = raw_resource_registry["relations"]
    if not isinstance(raw_resource_types, list) or len(raw_resource_types) > 100:
        raise PluginManifestError("invalid resource types")
    resource_types = []
    seen_resource_types = set()
    for item in raw_resource_types:
        if (not isinstance(item, Mapping)
                or set(item) - {"id", "version", "metadata", "domain_key"}
                or not {"id", "version", "metadata"}.issubset(item)
                or not isinstance(item.get("id"), str)
                or _KEY.fullmatch(item["id"]) is None
                or item["id"] in seen_resource_types
                or not isinstance(item.get("version"), str)
                or _VERSION.fullmatch(item["version"]) is None
                or not isinstance(item.get("metadata"), Mapping)
                or len(item["metadata"]) > 64):
            raise PluginManifestError("invalid resource type declaration")
        metadata = {}
        for key, field_type in item["metadata"].items():
            if (not isinstance(key, str) or _METADATA_KEY.fullmatch(key) is None
                    or re.search(r"password|secret|token|credential|private.?key|api.?key", key, re.I)
                    or not isinstance(field_type, str)
                    or field_type not in _RESOURCE_SCALARS):
                raise PluginManifestError("invalid resource metadata schema")
            metadata[key] = field_type
        domain_key = item.get("domain_key")
        if domain_key is not None and (
                not isinstance(domain_key, str)
                or _METADATA_KEY.fullmatch(domain_key) is None
                or metadata.get(domain_key) != "string"):
            raise PluginManifestError("invalid resource domain key")
        seen_resource_types.add(item["id"])
        normalized_type = {"id": item["id"], "version": item["version"],
                           "metadata": metadata}
        if domain_key is not None:
            normalized_type["domain_key"] = domain_key
        resource_types.append(normalized_type)
    seen_action_ids = set()
    declared_resource_types = tuple(seen_resource_types)
    for action in raw_assistant_actions:
        try:
            parsed_action = parse_assistant_action(
                action, plugin_id=name, plugin_permissions=permissions,
                plugin_resource_types=declared_resource_types)
        except (TypeError, ValueError) as exc:
            raise PluginManifestError("invalid assistant action") from exc
        local_id = parsed_action.id.split(".", 1)[1]
        if local_id in seen_action_ids:
            raise PluginManifestError("duplicate assistant action ID")
        seen_action_ids.add(local_id)
        assistant_actions.append(dict(action))
    if not isinstance(raw_resource_relations, list) or len(raw_resource_relations) > 200:
        raise PluginManifestError("invalid resource relations")
    resource_relations = []
    seen_relation_ids = set()
    for item in raw_resource_relations:
        if (not isinstance(item, Mapping)
                or set(item) != {"id", "source_type", "target_type"}
                or not isinstance(item.get("id"), str)
                or _KEY.fullmatch(item["id"]) is None
                or not item["id"].startswith(name + ".")
                or item["id"] in seen_relation_ids
                or not isinstance(item.get("source_type"), str)
                or item.get("source_type") not in seen_resource_types
                or not isinstance(item.get("target_type"), str)
                or _KEY.fullmatch(item["target_type"]) is None):
            raise PluginManifestError("invalid resource relation declaration")
        seen_relation_ids.add(item["id"])
        resource_relations.append({"id": item["id"],
                                   "source_type": item["source_type"],
                                   "target_type": item["target_type"]})
    declared_resource_type_ids = {item["id"] for item in resource_types}
    if any(item.get("resource_type") is not None
           and item["resource_type"] not in declared_resource_type_ids
           for item in notification_events):
        raise PluginManifestError("notification event resource type is not declared")
    navigation = data.get("navigation", [])
    if not isinstance(navigation, list) or len(navigation) > 100:
        raise PluginManifestError("invalid navigation")
    normalized_navigation = []
    seen = set()
    for item in navigation:
        if (not isinstance(item, Mapping)
                or set(item) - {"key", "path", "label", "permission", "roles"}
                or not {"key", "path", "label", "permission"}.issubset(item)):
            raise PluginManifestError("invalid navigation entry")
        key, path, label, permission = item["key"], item["path"], item["label"], item["permission"]
        roles = item.get("roles", [])
        if (not isinstance(key, str) or _KEY.fullmatch(key) is None or key in seen
                or not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/")
                or not isinstance(label, Mapping) or set(label) != {"pt", "en"}
                or any(not isinstance(label[lang], str) or not label[lang].strip() or len(label[lang]) > 100
                       for lang in ("pt", "en"))
                or permission is not None and (not isinstance(permission, str)
                                                or _CAPABILITY.fullmatch(permission) is None)
                or permission is not None and permission not in permissions):
            raise PluginManifestError("invalid navigation entry")
        if (not isinstance(roles, list) or len(roles) > 2
                or any(not isinstance(role, str) for role in roles)
                or len(set(roles)) != len(roles)
                or any(role not in {"client", "superadmin"} for role in roles)):
            raise PluginManifestError("invalid navigation roles")
        seen.add(key)
        normalized_navigation.append({"key": key, "path": path,
                                      "label": {"pt": label["pt"], "en": label["en"]},
                                      "permission": permission, "roles": list(roles)})
    return PluginManifest(
        name=name, version=version, entrypoint=entrypoint,
        api_min=api_min, api_max=api_max, dependencies=dependencies,
        features=features, permissions=permissions, services=services,
        navigation=tuple(normalized_navigation), configuration=configuration,
        email_integrations=email_integrations, email_templates=email_templates,
        events=events, notification_events=tuple(notification_events),
        periodic_tasks=tuple(periodic_tasks), ai_actions=ai_actions,
        assistant_actions=tuple(assistant_actions),
        configuration_schema=configuration_schema,
        resource_registry_version=resource_registry_version,
        resource_types=tuple(resource_types),
        resource_relations=tuple(resource_relations),
        integration_contract=any(key in data for key in (
            "features", "permissions", "services", "navigation", "configuration",
            "configuration_schema", "email_integrations", "email_templates", "events", "periodic_tasks",
            "ai_actions", "assistant_actions", "resource_registry", "notification_events")))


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
                "navigation": list(manifest.navigation),
                "configuration": list(manifest.configuration),
                "email_integrations": list(manifest.email_integrations),
                "email_templates": list(manifest.email_templates),
                "events": list(manifest.events),
                "notification_events": [
                    {**dict(item), "title": dict(item["title"]),
                     "body_fields": list(item["body_fields"]),
                     "required_body_fields": list(item.get("required_body_fields", ())),
                     "channels": list(item["channels"]),
                     **({"body_field_types": dict(item["body_field_types"])}
                        if item.get("body_field_types") else {})}
                    for item in manifest.notification_events],
                "ai_actions": list(manifest.ai_actions),
                "assistant_actions": [dict(item) for item in manifest.assistant_actions],
                "configuration_schema": [dict(item) for item in manifest.configuration_schema],
                "resource_registry": (None if manifest.resource_registry_version is None else {
                    "version": manifest.resource_registry_version,
                    "types": [dict(item) for item in manifest.resource_types],
                    "relations": [dict(item) for item in manifest.resource_relations],
                }),
            "integration_contract": manifest.integration_contract,
            })
            if parsed.name in self._sources:
                raise PluginManifestError("duplicate plugin ID")
            self._sources[parsed.name] = source

    def describe(self, plugin_id, *, state):
        source = self._sources.get(plugin_id)
        if source is None:
            return None
        manifest = source.manifest
        approved_actions = set(source.approved_assistant_actions)
        expose_declared_actions = source.assistant_action_catalog_enabled
        return {
            "id": manifest.name, "version": manifest.version,
            "compatibility": {"api_min": manifest.api_min, "api_max": manifest.api_max},
            "features": manifest.features, "permissions": manifest.permissions,
            "services": manifest.services, "navigation": manifest.navigation,
            "configuration": manifest.configuration,
            "configuration_schema": manifest.configuration_schema,
            "email_integrations": manifest.email_integrations,
            "email_templates": manifest.email_templates,
            "events": manifest.events,
            "notification_events": manifest.notification_events,
            "ai_actions": manifest.ai_actions,
            "assistant_actions": tuple(
                dict(item) for item in manifest.assistant_actions
                if expose_declared_actions or item.get("id") in approved_actions),
            "resource_types": tuple(dict(item) for item in manifest.resource_types),
            "resource_relations": tuple(dict(item) for item in manifest.resource_relations),
            "resource_registry_version": manifest.resource_registry_version,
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
