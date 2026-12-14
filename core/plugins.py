"""Explicit, lazy plugin discovery and staged registration for Core API v1."""
from dataclasses import dataclass, field
from collections.abc import Mapping
from types import MappingProxyType
import re
import importlib
import logging
import sqlite3
from flask import Blueprint, abort, request

from .contracts import (CORE_API_VERSION, AuthorizationDecision, AuthorizationRequest, CoreConfig,
                        CoreServices, PluginManifest)
from .csrf import MUTATING_METHODS, SAFE_METHODS
from .assistant_actions import parse_assistant_action
from .plugin_audit import PluginAuditSink


_log = logging.getLogger("47flare.plugins")


def _log_plugin_registration_failure(plugin_id, phase, error):
    """Record bounded diagnostics without exception messages or tracebacks."""
    error_type = type(error).__name__
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,79}", error_type):
        error_type = "UnknownError"
    sqlite_code = getattr(error, "sqlite_errorname", None)
    if not isinstance(error, sqlite3.Error) or not isinstance(sqlite_code, str) \
            or not re.fullmatch(r"SQLITE_[A-Z0-9_]{1,60}", sqlite_code):
        sqlite_code = "none"
    errno = getattr(error, "errno", None)
    errno = errno if isinstance(error, OSError) and type(errno) is int and 0 <= errno <= 4096 else 0
    _log.error("plugin_registration_failed plugin=%s phase=%s error_type=%s sqlite_code=%s errno=%s",
               plugin_id, phase, error_type, sqlite_code, errno)


class PluginError(RuntimeError):
    pass


class PluginCompatibilityError(PluginError):
    pass


class PluginDependencyError(PluginError):
    pass


class PluginInitializationError(PluginError):
    pass


class PluginFatalError(PluginError):
    """The app must not start with a partially trusted plugin surface."""


def _freeze_value(value):
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_value(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze_value(item) for item in value)
    return value


def _freeze_mapping(value):
    if not isinstance(value, Mapping):
        raise TypeError("plugin_ports must be a mapping")
    return MappingProxyType({key: _freeze_value(item) for key, item in value.items()})


class _PluginServicesView:
    """Delegate common Core services while exposing only scoped feature ports."""
    __slots__ = ("_base", "plugin_ports", "_plugin_configuration", "resources", "_audit")

    def __init__(self, base, plugin_ports, plugin_configuration=None, *, resources=None,
                 audit=None):
        object.__setattr__(self, "_base", base)
        object.__setattr__(self, "plugin_ports", plugin_ports)
        object.__setattr__(self, "_plugin_configuration", plugin_configuration)
        object.__setattr__(self, "resources", resources)
        object.__setattr__(self, "_audit", audit)

    def __getattr__(self, name):
        if name == "resource_registry":
            raise AttributeError("unscoped resource registry is host-only")
        if name == "plugin_ports":
            return object.__getattribute__(self, name)
        if name == "plugin_configuration":
            return object.__getattribute__(self, "_plugin_configuration")
        if name == "resources":
            return object.__getattribute__(self, name)
        if name == "audit":
            audit = object.__getattribute__(self, "_audit")
            return audit if audit is not None else getattr(
                object.__getattribute__(self, "_base"), "audit")
        return getattr(object.__getattribute__(self, "_base"), name)

    def __getattribute__(self, name):
        if name in {"_base", "_plugin_configuration", "_audit"}:
            raise AttributeError("plugin Core service internals are host-only")
        return object.__getattribute__(self, name)

    def __setattr__(self, name, _value):
        raise AttributeError("plugin Core services view is read-only")


@dataclass(frozen=True)
class PluginSource:
    manifest: PluginManifest
    loader: object
    # Host-owned allowlist of capability bundles visible to this plugin only.
    port_keys: tuple[str, ...] = ()
    # Some plugins have host-owned schema preparation; never run that as a
    # startup side effect. Such lifecycle initialization needs explicit host action.
    initialize_on_startup: bool = True
    # Host-owned approval per action. Manifest declarations alone are not approval.
    approved_assistant_actions: tuple[str, ...] = ()
    # Dynamic catalog mode is host-only and remains off for optional distributions.
    assistant_action_catalog_enabled: bool = False
    # Host-owned list of resource and relation IDs this plugin may discover.
    resource_read_types: tuple[str, ...] = ()
    resource_read_relations: tuple[str, ...] = ()
    # Private host context bindings scoped to exact declared service keys.
    platform_contexts: Mapping[str, str] = field(default_factory=dict)
    # Optional host approvals for notification audience and delivery guards.
    notification_event_approvals: Mapping[str, Mapping[str, str]] = field(default_factory=dict)


def lazy_module_factory(module_name, factory_name="create_plugin"):
    """Return a loader that imports only when an explicitly enabled plugin loads."""
    def load():
        module = importlib.import_module(module_name)
        factory = getattr(module, factory_name)
        return factory()
    return load


@dataclass
class _Staged:
    blueprints: list[tuple[Blueprint, dict, str | None, dict]] = field(default_factory=list)
    menus: list[dict] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    assistant_actions: dict[str, object] = field(default_factory=dict)
    assistant_action_receipt_resolvers: dict[str, object] = field(default_factory=dict)
    periodic_tasks: dict[str, object] = field(default_factory=dict)
    notification_delivery_guards: dict[str, object] = field(default_factory=dict)


class PluginContext:
    """Restricted plugin-facing registration context; registration is staged."""
    def __init__(self, name, services, config, stage, *, manifest=None,
                 approved_assistant_actions=(), notification_event_approvals=None,
                 assistant_action_catalog_enabled=False):
        self.name = name
        self.services = services
        self.config = config.for_plugin(name)
        self.secrets = getattr(services, "secrets", None)
        self._stage = stage
        self.settings = getattr(services, "plugin_configuration", None)
        self.resources = getattr(services, "resources", None)
        self.events = getattr(services, "plugin_ports", {}).get("core.events")
        self._assistant_action_ids = frozenset(
            item.get("id") for item in getattr(manifest, "assistant_actions", ()))
        self._approved_assistant_actions = frozenset(approved_assistant_actions)
        self._assistant_action_catalog_enabled = assistant_action_catalog_enabled
        self._periodic_task_declarations = {
            item.get("id"): item for item in getattr(manifest, "periodic_tasks", ())}
        self._notification_declarations = {
            item.get("event"): item for item in getattr(manifest, "notification_events", ())}
        self._notification_event_approvals = dict(notification_event_approvals or {})

    def add_blueprint(self, blueprint, **options):
        if not isinstance(blueprint, Blueprint):
            raise TypeError("plugin route registration requires a Flask Blueprint")
        permission = options.pop("permission", None)
        policies = options.pop("policies", {})
        if permission is not None:
            self.add_permission(permission)
        if not isinstance(policies, Mapping):
            raise ValueError("blueprint policies must be a mapping")
        normalized = {}
        for endpoint, policy in policies.items():
            if not isinstance(endpoint, str) or not endpoint:
                raise ValueError("policy endpoint must be a non-empty string")
            if isinstance(policy, str):
                self.add_permission(policy)
                normalized[endpoint] = policy
                continue
            if not isinstance(policy, Mapping) or not policy:
                raise ValueError("endpoint policy must be a permission or method map")
            methods = {}
            for method, method_permission in policy.items():
                method = str(method).upper()
                if not re.fullmatch(r"[A-Z]+", method):
                    raise ValueError("policy method is invalid")
                self.add_permission(method_permission)
                methods[method] = method_permission
            normalized[endpoint] = methods
        if permission is None and not normalized:
            raise ValueError("every plugin blueprint requires an explicit route policy")
        self._stage.blueprints.append((blueprint, dict(options), permission, normalized))

    def add_menu_item(self, item):
        if not isinstance(item, Mapping) or not all(
                key in item for key in ("key", "label", "endpoint")):
            raise ValueError("menu item requires key, label, and endpoint")
        label = item["label"]
        if not isinstance(label, Mapping) or not all(
                isinstance(label.get(language), str) for language in ("pt", "en")):
            raise ValueError("menu labels require Portuguese and English text")
        permission = item.get("permission")
        if permission is not None:
            self.add_permission(permission)
        normalized = dict(item)
        normalized["permission"] = permission
        roles = normalized.get("roles", ())
        if (not isinstance(roles, (list, tuple))
                or any(not isinstance(role, str) for role in roles)
                or len(set(roles)) != len(roles)
                or any(role not in {"client", "superadmin"} for role in roles)):
            raise ValueError("menu roles must be client and/or superadmin")
        if "roles" in normalized:
            normalized["roles"] = tuple(roles)
        self._stage.menus.append(normalized)

    def add_permission(self, permission):
        if not isinstance(permission, str) or not re.fullmatch(
                r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_.-]*", permission):
            raise ValueError("permission must use canonical module:action syntax")
        self._stage.permissions.append(permission)

    def register_assistant_action(self, action_id, handler, *, receipt_resolver=None):
        """Stage a declared action only when host approved its exact catalog mode."""
        if action_id not in self._assistant_action_ids:
            raise ValueError("assistant action is not declared in the plugin manifest")
        if (not self._assistant_action_catalog_enabled
                and action_id not in self._approved_assistant_actions):
            return False
        if not callable(handler) or action_id in self._stage.assistant_actions:
            raise ValueError("assistant action handler is invalid or duplicated")
        if receipt_resolver is not None and not callable(receipt_resolver):
            raise ValueError("assistant action receipt resolver is invalid")
        self._stage.assistant_actions[action_id] = handler
        if receipt_resolver is not None:
            self._stage.assistant_action_receipt_resolvers[action_id] = receipt_resolver
        return True

    def register_periodic_task(self, task_id, handler):
        """Register only a declared callback; execution belongs to a host worker."""
        if task_id not in self._periodic_task_declarations or not callable(handler):
            raise ValueError("periodic_task_not_declared")
        if task_id in self._stage.periodic_tasks:
            raise ValueError("periodic_task_duplicate")
        self._stage.periodic_tasks[task_id] = handler

    def register_notification_delivery_guard(self, event_type, handler):
        """Register a synchronous checker only for a host-approved event."""
        declaration = self._notification_declarations.get(event_type)
        approval = self._notification_event_approvals.get(event_type)
        if (declaration is None or approval is None
                or not declaration.get("delivery_guard")
                or declaration.get("delivery_guard") != approval.get("delivery_guard")
                or declaration.get("resource_type") != approval.get("resource_type")
                or declaration.get("admin_recipients") != approval.get("admin_recipients")
                or event_type in self._stage.notification_delivery_guards
                or not callable(handler)):
            raise ValueError("notification_delivery_guard_not_approved")
        self._stage.notification_delivery_guards[event_type] = handler


class PluginManager:
    def __init__(self, app, services, config=None, *, trusted_plugins=(), csrf_protector=None):
        self.app = app
        # The manager owns a detached immutable snapshot. Plugins only receive
        # the named bundles explicitly granted by their trusted PluginSource.
        self.services = services
        self._plugin_ports = _freeze_mapping(getattr(services, "plugin_ports", {}))
        self.config = config or CoreConfig()
        self.trusted_plugins = frozenset(trusted_plugins)
        self.sources = {}
        self._seen = set()
        self.states = {}
        self.diagnostics = {}
        self.menus = []
        self.permissions = set()
        self.permission_owners = {}
        self._instances = {}
        self.assistant_action_handlers = {}
        self.assistant_action_receipt_resolvers = {}
        self.assistant_actions = {}
        self.periodic_tasks = {}
        self.notification_delivery_guards = {}
        self._disabled = set()
        if csrf_protector is None:
            raise ValueError("Core requires a CSRF protector")
        self.csrf = csrf_protector
        self._route_policies = {}
        self._plugin_endpoints = set()
        self._endpoint_roles = {}
        # Set only after the serving host has durably acknowledged this
        # manager's complete composition. The Plugin Manager can therefore
        # identify its own runtime composition without relying solely on a
        # Flask extension lookup in each request context.
        self.applied_composition_id = None
        # Registered before plugins: a plugin blueprint hook cannot short-circuit
        # this host-level authorization and CSRF guard.
        app.before_request(self._guard_plugin_request)

    def _guard_plugin_request(self):
        if request.endpoint not in self._plugin_endpoints:
            return None
        permission = self._route_policies.get((request.endpoint, request.method))
        if permission is None and request.method == "HEAD":
            # Flask dispatches HEAD through GET handlers by default. Keep the
            # route's GET authorization policy for that safe HTTP method.
            permission = self._route_policies.get((request.endpoint, "GET"))
        if permission is None:
            abort(403)
        requires_csrf = request.method in MUTATING_METHODS or request.method not in SAFE_METHODS
        if requires_csrf and not self.csrf.validate_current_request():
            abort(400, description="CSRF validation failed")
        try:
            identity = self.services.identity.current_identity()
        except Exception:
            abort(403)
        if identity is None or identity.authenticated is not True:
            abort(401)
        allowed_roles = self._endpoint_roles.get(request.endpoint, ())
        if allowed_roles and identity.role not in allowed_roles:
            abort(403)
        try:
            args = request.view_args or {}
            client = (self.services.client_context()
                      if self.services.client_context else None)
            hosting_id = args.get("hosting_id")
            if hosting_id is not None and self.services.hosting_context is None:
                abort(403)
            hosting = (self.services.hosting_context(hosting_id)
                       if hosting_id is not None else None)
            if hosting_id is not None and hosting is None:
                abort(403)
            decision = self.services.authorization.authorize(
                AuthorizationRequest(identity=identity, permission=permission, client=client,
                                     hosting=hosting, resource_id=args.get("resource_id")))
        except Exception:
            abort(403)
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            abort(403)
        return None

    def discover(self, sources):
        """Register metadata only. Does not invoke loaders or import plugin code."""
        for source in sources:
            manifest = source.manifest
            if manifest.name in self._seen:
                raise PluginError(f"duplicate plugin: {manifest.name}")
            self._seen.add(manifest.name)
            if manifest.name not in self.trusted_plugins:
                self.states[manifest.name] = "untrusted"
                self.diagnostics[manifest.name] = {"code": "plugin_not_allowlisted"}
                continue
            self.sources[manifest.name] = source
            try:
                self._check_compatibility(manifest)
                self.states[manifest.name] = "discovered"
                self.diagnostics[manifest.name] = {"code": "compatible"}
            except PluginCompatibilityError:
                self.states[manifest.name] = "incompatible"
                self.diagnostics[manifest.name] = {"code": "core_api_incompatible"}

    @staticmethod
    def _check_compatibility(manifest):
        def parse(value):
            if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+\.\d+", value):
                raise PluginCompatibilityError(f"invalid API version for {manifest.name}")
            return tuple(int(part) for part in value.split("."))
        if not isinstance(manifest.name, str) or not re.fullmatch(
                r"[a-z][a-z0-9-]{0,62}", manifest.name):
            raise PluginCompatibilityError("invalid plugin identifier")
        if not isinstance(manifest.entrypoint, str) or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*", manifest.entrypoint):
            raise PluginCompatibilityError(f"invalid entry point for {manifest.name}")
        parse(manifest.version)
        current, lower, upper = map(parse, (CORE_API_VERSION, manifest.api_min, manifest.api_max))
        if not lower <= current <= upper:
            raise PluginCompatibilityError(f"{manifest.name} requires Core API {manifest.api_min}..{manifest.api_max}; current {CORE_API_VERSION}")
        if (not isinstance(manifest.dependencies, tuple)
                or any(not isinstance(dep, str) for dep in manifest.dependencies)
                or len(set(manifest.dependencies)) != len(manifest.dependencies)
                or manifest.name in manifest.dependencies):
            raise PluginCompatibilityError(f"invalid dependency list for {manifest.name}")
        for dependency in manifest.dependencies:
            if not isinstance(dependency, str) or not re.fullmatch(
                    r"[a-z][a-z0-9-]{0,62}", dependency):
                raise PluginCompatibilityError(f"invalid dependency identifier for {manifest.name}")
        if not isinstance(manifest.assistant_actions, tuple):
            raise PluginCompatibilityError(f"invalid assistant action list for {manifest.name}")
        if not isinstance(manifest.periodic_tasks, tuple):
            raise PluginCompatibilityError(f"invalid periodic task list for {manifest.name}")
        task_ids = set()
        for task in manifest.periodic_tasks:
            if (not isinstance(task, Mapping)
                    or set(task) != {"id", "interval_seconds", "timeout_seconds"}
                    or not isinstance(task.get("id"), str)
                    or re.fullmatch(r"[a-z][a-z0-9_.-]{0,79}", task["id"]) is None
                    or task["id"] in task_ids
                    or type(task.get("interval_seconds")) is not int
                    or not 10 <= task["interval_seconds"] <= 86400
                    or type(task.get("timeout_seconds")) is not int
                    or not 1 <= task["timeout_seconds"] <= min(3600, task["interval_seconds"])):
                raise PluginCompatibilityError(f"invalid periodic task declaration for {manifest.name}")
            task_ids.add(task["id"])
        seen_action_ids = set()
        try:
            for item in manifest.assistant_actions:
                parsed = parse_assistant_action(
                    item, plugin_id=manifest.name, plugin_permissions=manifest.permissions,
                    plugin_resource_types=tuple(
                        resource.get("id") for resource in manifest.resource_types))
                local_id = parsed.id.split(".", 1)[1]
                if local_id in seen_action_ids:
                    raise ValueError("duplicate assistant action")
                seen_action_ids.add(local_id)
        except (TypeError, ValueError) as exc:
            raise PluginCompatibilityError(
                f"invalid assistant action declaration for {manifest.name}") from exc
        from .plugin_configuration import validate_configuration_schema
        try:
            validate_configuration_schema(
                manifest.configuration_schema, legacy_keys=manifest.configuration,
                plugin_id=manifest.name)
        except (TypeError, ValueError) as exc:
            raise PluginCompatibilityError(
                f"invalid configuration schema for {manifest.name}") from exc

    def _validate_stage(self, name, stage):
        names = [blueprint.name for blueprint, _, _, _ in stage.blueprints]
        if len(set(names)) != len(names) or any(item in self.app.blueprints for item in names):
            raise PluginFatalError(f"duplicate blueprint name in plugin {name}")
        keys = [item["key"] for item in stage.menus]
        existing_keys = {item["key"] for item in self.menus}
        if (any(not isinstance(key, str) or not key for key in keys)
                or len(set(keys)) != len(keys) or existing_keys.intersection(keys)):
            raise PluginFatalError(f"invalid or duplicate menu key in plugin {name}")
        for item in stage.menus:
            declared = next((entry for entry in self.sources[name].manifest.navigation
                             if entry["key"] == item["key"]), None)
            if declared is not None and (set(item.get("roles", ())) != set(declared.get("roles", ()))
                                         or item["permission"] != declared["permission"]):
                raise PluginFatalError(f"menu policy does not match manifest for {name}")
            if item["permission"] is not None and item["permission"] not in stage.permissions:
                raise PluginFatalError(f"menu permission not registered by plugin {name}")
            if not isinstance(item["endpoint"], str) or "." not in item["endpoint"]:
                raise PluginFatalError(f"invalid menu endpoint in plugin {name}")
            if not any(item["endpoint"].startswith(blueprint.name + ".")
                       for blueprint, _, _, _ in stage.blueprints):
                raise PluginFatalError(f"menu endpoint is outside plugin blueprints for {name}")
        source = self.sources[name]
        self._validate_assistant_action_allowlist(source)
        declared_actions = {item.get("id") for item in source.manifest.assistant_actions}
        expected_actions = (declared_actions if source.assistant_action_catalog_enabled
                            else set(source.approved_assistant_actions))
        if set(stage.assistant_actions) != expected_actions:
            raise PluginFatalError(
                f"approved assistant actions were not fully registered by plugin {name}")
        if not set(stage.assistant_action_receipt_resolvers).issubset(
                stage.assistant_actions):
            raise PluginFatalError(
                f"receipt resolver is not bound to a registered action in plugin {name}")
        declared_tasks = {item["id"] for item in source.manifest.periodic_tasks}
        if set(stage.periodic_tasks) != declared_tasks:
            raise PluginFatalError(
                f"periodic task registrations do not match manifest for {name}")
        expected_guards = {event for event, approval in
                           source.notification_event_approvals.items()
                           if approval.get("delivery_guard")}
        if set(stage.notification_delivery_guards) != expected_guards:
            raise PluginFatalError(
                f"approved notification delivery guards were not fully registered by plugin {name}")

    def _scoped_services(self, source):
        ports = self._plugin_ports
        allowed = {}
        self._validate_port_keys(source)
        for key in source.port_keys:
            if key in ports:
                capability = ports[key]
                scope = getattr(capability, "for_plugin", None)
                # Providers use this optional hook to bind a generic capability
                # to the allowlisted plugin before it crosses the boundary.
                if callable(scope) and key == "core.account_directory":
                    allowed[key] = scope(source.manifest.name,
                                         source.manifest.permissions)
                elif callable(scope) and key == "core.events":
                    allowed[key] = scope(source.manifest.name,
                                         source.manifest.events,
                                         source.manifest.permissions,
                                         source.manifest.notification_events)
                elif callable(scope) and key == "core.service_entitlements":
                    allowed[key] = scope(source.manifest.name,
                                         source.manifest.permissions)
                elif callable(scope) and key == "sql-manager.sql":
                    allowed[key] = scope(source.manifest.name,
                                         source.manifest.permissions,
                                         source.manifest.services)
                elif callable(scope) and key == "core.resource_authorization":
                    allowed[key] = scope(source.manifest.name,
                                         source.manifest.permissions,
                                         source.manifest.services,
                                         tuple(item.get("id") for item in
                                               source.manifest.resource_types))
                elif callable(scope) and key == "core.platform_context":
                    allowed[key] = scope(source.manifest.name,
                                         source.manifest.services,
                                         source.platform_contexts)
                else:
                    allowed[key] = scope(source.manifest.name) if callable(scope) else capability
        configuration = getattr(self.services, "plugin_configuration", None)
        scoped_configuration = (configuration.for_plugin(
                                    source.manifest.name,
                                    source.manifest.configuration_schema)
                                if configuration is not None else None)
        resource_registry = getattr(self.services, "resource_registry", None)
        resources = (resource_registry.for_plugin(
            source.manifest.name, source.manifest,
            readable_types=source.resource_read_types,
            readable_relations=source.resource_read_relations,
            identity=self.services.identity,
            client_context=self.services.client_context,
            authorization=self.services.authorization,
            account_context_resolver=allowed.get("core.account_context"),
            active_plugin=lambda plugin_id: (plugin_id == "core"
                                             or self.states.get(plugin_id) == "enabled"))
            if resource_registry is not None else None)
        return _PluginServicesView(
            self.services, MappingProxyType(allowed), scoped_configuration,
            resources=resources,
            audit=PluginAuditSink(
                plugin_id=source.manifest.name, sink=self.services.audit,
                identity=self.services.identity,
                client_context=getattr(self.services, "client_context", None),
                account_context_resolver=allowed.get("core.account_context")))

    @staticmethod
    def _validate_port_keys(source):
        keys = source.port_keys
        if (not isinstance(keys, tuple)
                or any(not isinstance(key, str) or not key for key in keys)
                or len(set(keys)) != len(keys)):
            raise PluginFatalError(
                f"invalid capability allowlist for {source.manifest.name}")
        for field, values in (("resource types", source.resource_read_types),
                              ("resource relations", source.resource_read_relations)):
            if (not isinstance(values, tuple)
                    or any(not isinstance(item, str) or re.fullmatch(
                        r"[a-z][a-z0-9_.-]{0,79}", item) is None for item in values)
                    or len(set(values)) != len(values)):
                raise PluginFatalError(
                    f"invalid host {field} allowlist for {source.manifest.name}")

    @staticmethod
    def _validate_assistant_action_allowlist(source):
        allowed = source.approved_assistant_actions
        declared = {item.get("id") for item in source.manifest.assistant_actions}
        if (not isinstance(allowed, tuple)
                or any(not isinstance(item, str) for item in allowed)
                or len(set(allowed)) != len(allowed)
                or not set(allowed).issubset(declared)):
            raise PluginFatalError(
                f"invalid assistant action allowlist for {source.manifest.name}")

    @staticmethod
    def _relative_endpoint(blueprint, endpoint):
        prefix = blueprint.name + "."
        return endpoint[len(prefix):] if endpoint.startswith(prefix) else endpoint

    def _policies_for_blueprint(self, blueprint, permission, policies, stage):
        matching = {}
        for endpoint, policy in policies.items():
            full = endpoint if endpoint.startswith(blueprint.name + ".") else None
            relative = self._relative_endpoint(blueprint, endpoint)
            matching[full or relative] = policy
        used = set()
        resolved = {}
        for rule in self.app.url_map.iter_rules():
            if not rule.endpoint.startswith(blueprint.name + "."):
                continue
            relative = self._relative_endpoint(blueprint, rule.endpoint)
            policy = matching.get(rule.endpoint, matching.get(relative))
            if policy is None:
                policy = permission
            else:
                used.add(rule.endpoint if rule.endpoint in matching else relative)
            method_map = policy if isinstance(policy, Mapping) else {}
            default = policy if isinstance(policy, str) else permission
            for method in rule.methods:
                selected = method_map.get(method)
                if selected is None and method == "HEAD":
                    selected = method_map.get("GET")
                if selected is None and method == "OPTIONS":
                    selected = method_map.get("GET") or next(iter(method_map.values()), None)
                if selected is None:
                    selected = default
                if selected is None or selected not in stage.permissions:
                    raise PluginFatalError(
                        f"route {rule.endpoint} {method} has no explicit registered permission")
                resolved[(rule.endpoint, method)] = selected
        unknown = set(matching) - used
        if unknown:
            raise PluginFatalError(
                f"unknown route policy endpoint(s) for {blueprint.name}: {', '.join(sorted(unknown))}")
        return resolved

    def _order(self, enabled):
        enabled = set(enabled)
        ordered, visiting, visited = [], set(), set()

        def visit(name):
            if name in visiting:
                self.states[name] = "dependency_failed"
                return False
            if name in visited:
                return self.states.get(name) not in {"dependency_failed", "incompatible"}
            if name not in self.sources:
                if self.states.get(name) != "untrusted":
                    self.states[name] = "missing"
                    self.diagnostics[name] = {"code": "plugin_not_found"}
                return False
            if self.states.get(name) == "incompatible":
                return False
            visiting.add(name)
            dependencies_ok = True
            for dep in self.sources[name].manifest.dependencies:
                if dep not in enabled:
                    dependencies_ok = False
                    self.diagnostics[name] = {"code": "dependency_not_enabled", "dependency": dep}
                elif not visit(dep):
                    dependencies_ok = False
            visiting.remove(name)
            visited.add(name)
            if not dependencies_ok:
                self.states[name] = "dependency_failed"
                self.diagnostics.setdefault(name, {"code": "dependency_unavailable"})
                return False
            ordered.append(name)
            return True

        for name in sorted(enabled):
            visit(name)
        return ordered

    def activate(self, enabled=()):
        """Stage all routes, validate the composition, then initialize a new app."""
        failed = set()
        candidates = []
        enabled = set(enabled)
        for name, state in tuple(self.states.items()):
            if name not in enabled and state == "discovered":
                self.states[name] = "disabled"
                self.diagnostics[name] = {
                    "code": "disabled_by_configuration",
                    "source_available": True,
                }
        enabled -= self._disabled
        for name in set(enabled) - self.sources.keys():
            if self.states.get(name) != "untrusted":
                self.states[name] = "missing"
                self.diagnostics[name] = {"code": "plugin_not_found"}
        ordered_names = self._order(enabled)
        # Reject malformed host allowlists before calling any plugin loader.
        for name in ordered_names:
            self._validate_port_keys(self.sources[name])
        for name in ordered_names:
            if name in self._instances:
                self.states[name] = "enabled"
                continue
            manifest = self.sources[name].manifest
            if set(manifest.dependencies) & failed:
                self.states[name] = "dependency_failed"
                self.diagnostics[name] = {"code": "dependency_failed"}
                failed.add(name)
                continue
            stage = _Staged()
            source = self.sources[name]
            self._validate_assistant_action_allowlist(source)
            context = PluginContext(
                name, self._scoped_services(source), self.config, stage,
                manifest=manifest,
                approved_assistant_actions=source.approved_assistant_actions,
                notification_event_approvals=source.notification_event_approvals,
                assistant_action_catalog_enabled=source.assistant_action_catalog_enabled)
            plugin = None
            phase = "loader"
            try:
                loader = source.loader
                plugin = loader() if callable(loader) else loader.load()
                if not all(callable(getattr(plugin, method, None))
                           for method in ("register", "initialize", "shutdown")):
                    raise PluginInitializationError("plugin lifecycle is incomplete")
                phase = "register"
                plugin.register(context)
                phase = "stage_validation"
                if manifest.integration_contract:
                    registered_permissions = set(stage.permissions) - {"core:authenticated"}
                    if not registered_permissions.issubset(set(manifest.permissions)):
                        raise PluginFatalError(
                            f"plugin {name} registered a permission absent from its manifest")
                    declared_navigation = {item["key"] for item in manifest.navigation}
                    registered_navigation = {item["key"] for item in stage.menus}
                    if declared_navigation and declared_navigation != registered_navigation:
                        raise PluginFatalError(
                            f"plugin {name} navigation does not match its manifest")
                self._validate_stage(name, stage)
            except PluginFatalError:
                self._shutdown_plugin(plugin, context)
                raise
            except Exception as exc:
                _log_plugin_registration_failure(name, phase, exc)
                self.states[name] = "failed"
                self.diagnostics[name] = {"code": "initialization_failed", "error_type": type(exc).__name__}
                failed.add(name)
                self._shutdown_plugin(plugin, context)
                try:
                    self.services.audit.emit("plugin_initialization_failed", {"plugin": name, "error_type": type(exc).__name__})
                except Exception:
                    pass
                continue
            candidates.append((name, plugin, context, stage))

        # Validate collisions across the complete staged composition before any
        # plugin lifecycle initialization can run.
        staged_blueprint_names = set(self.app.blueprints)
        staged_menu_keys = {item["key"] for item in self.menus}
        for name, _plugin, _context, stage in candidates:
            self._validate_stage(name, stage)
            for blueprint, _options, _permission, _policies in stage.blueprints:
                if blueprint.name in staged_blueprint_names:
                    raise PluginFatalError(f"duplicate blueprint name in plugin composition: {blueprint.name}")
                staged_blueprint_names.add(blueprint.name)
            for item in stage.menus:
                if item["key"] in staged_menu_keys:
                    raise PluginFatalError(f"duplicate menu key in plugin composition: {item['key']}")
                staged_menu_keys.add(item["key"])

        # Route registration is performed on the new, not-yet-returned Flask
        # instance. Any failure aborts the factory; Flask has no general route
        # rollback API, so this object must never be published.
        route_pairs = {
            (rule.rule, method): rule.endpoint
            for rule in self.app.url_map.iter_rules()
            for method in rule.methods
        }
        for name, plugin, context, stage in candidates:
            for blueprint, options, _permission, _policies in stage.blueprints:
                try:
                    self.app.register_blueprint(blueprint, **options)
                except Exception as exc:
                    for _n, candidate, candidate_context, _s in reversed(candidates):
                        self._shutdown_plugin(candidate, candidate_context)
                    raise PluginFatalError(
                        f"unsafe route registration for trusted plugin {name}"
                    ) from exc
                endpoints = [endpoint for endpoint in self.app.view_functions
                             if endpoint.startswith(blueprint.name + ".")]
                if not endpoints:
                    for _n, candidate, candidate_context, _s in reversed(candidates):
                        self._shutdown_plugin(candidate, candidate_context)
                    raise PluginFatalError(f"plugin {name} registered an empty blueprint")
                policy_map = self._policies_for_blueprint(
                    blueprint, _permission, _policies, stage)
                for rule in self.app.url_map.iter_rules():
                    if not rule.endpoint.startswith(blueprint.name + "."):
                        continue
                    for method in rule.methods:
                        key = (rule.rule, method)
                        # Flask gives every rule an automatic OPTIONS method.
                        # Multiple endpoint functions may safely share that
                        # non-mutating method on one URL; Werkzeug dispatches
                        # the concrete operation by its requested method.
                        if method != "OPTIONS" and key in route_pairs:
                            for _n, candidate, candidate_context, _s in reversed(candidates):
                                self._shutdown_plugin(candidate, candidate_context)
                            raise PluginFatalError(
                                f"route collision for {rule.rule} {method}: "
                                f"{route_pairs[key]} and {rule.endpoint}")
                        route_pairs.setdefault(key, rule.endpoint)
                        policy = policy_map.get((rule.endpoint, method))
                        if policy is None:
                            for _n, candidate, candidate_context, _s in reversed(candidates):
                                self._shutdown_plugin(candidate, candidate_context)
                            raise PluginFatalError(f"missing policy for {rule.endpoint} {method}")
                        self._plugin_endpoints.add(rule.endpoint)
                        self._route_policies[(rule.endpoint, method)] = policy

        registered_endpoints = set(self.app.view_functions)
        for name, plugin, context, stage in candidates:
            for item in stage.menus:
                if item["endpoint"] not in registered_endpoints:
                    for _n, candidate, candidate_context, _s in reversed(candidates):
                        self._shutdown_plugin(candidate, candidate_context)
                    raise PluginFatalError(f"menu endpoint not registered for plugin {name}")

        for _name, _plugin, _context, stage in candidates:
            for item in stage.menus:
                if item.get("roles"):
                    self._endpoint_roles[item["endpoint"]] = frozenset(item["roles"])

        initialized = []
        try:
            for name, plugin, context, _stage in candidates:
                if not self.sources[name].initialize_on_startup:
                    continue
                plugin.initialize(context)
                initialized.append((name, plugin, context))
        except Exception as exc:
            for _candidate_name, candidate, candidate_context, _candidate_stage in reversed(candidates):
                self._shutdown_plugin(candidate, candidate_context)
            try:
                self.services.audit.emit("plugin_initialization_failed", {
                    "plugin": name, "error_type": type(exc).__name__})
            except Exception:
                pass
            raise PluginFatalError(
                f"plugin initialization failed; Core app construction aborted for {name}"
            ) from exc

        for name, plugin, context, stage in candidates:
            # The owning plugin is host-assigned metadata.  Endpoint prefixes
            # are blueprint implementation details and are not the plugin ID.
            self.menus.extend({**item, "plugin_id": name} for item in stage.menus)
            self.permissions.update(stage.permissions)
            for permission in stage.permissions:
                if permission == "core:authenticated":
                    continue
                self.permission_owners.setdefault(permission, set()).add(name)
            declared_actions = {item["id"]: item for item in
                                self.sources[name].manifest.assistant_actions}
            for local_id, handler in stage.assistant_actions.items():
                qualified_id = f"{name}.{local_id}"
                self.assistant_actions[qualified_id] = declared_actions[local_id]
                self.assistant_action_handlers[qualified_id] = handler
                receipt_resolver = stage.assistant_action_receipt_resolvers.get(local_id)
                if receipt_resolver is not None:
                    self.assistant_action_receipt_resolvers[qualified_id] = receipt_resolver
            for task_id, handler in stage.periodic_tasks.items():
                self.periodic_tasks[f"{name}:{task_id}"] = handler
            self.notification_delivery_guards.update(stage.notification_delivery_guards)
            self._instances[name] = (plugin, context)
            self.states[name] = "enabled"
            self.diagnostics[name] = {
                "code": "enabled",
                "initialization": ("deferred" if not self.sources[name].initialize_on_startup
                                  else "complete"),
            }
        return dict(self.states)

    @staticmethod
    def _shutdown_plugin(plugin, context):
        if plugin is None:
            return
        try:
            shutdown = getattr(plugin, "shutdown", None)
            if shutdown:
                shutdown(context)
        except Exception:
            pass

    def disable(self, name):
        """Disable at runtime is deliberately unsupported; restart with it omitted."""
        if name in self._instances:
            raise PluginError("runtime disable is not supported; restart Core without the plugin")
        self._disabled.add(name)
        self.states[name] = "disabled"
        self.diagnostics[name] = {"code": "disabled_by_configuration"}

    def resource_view_for(self, plugin_id):
        """Return an active plugin's host-scoped Registry view to Core routes.

        This accessor does not authorize a read itself. Every operation on the
        returned view still revalidates identity, context, permission, host
        scopes, resource/service state and audit requirements.
        """
        if self.states.get(plugin_id) != "enabled":
            return None
        instance = self._instances.get(plugin_id)
        if instance is None or not isinstance(instance, tuple) or len(instance) != 2:
            return None
        context = instance[1]
        services = getattr(context, "services", None)
        resources = getattr(services, "resources", None)
        return resources if resources is not None else None

    def invoke_domain_plugin_hook(self, plugin_id, hook, *args):
        """Invoke one fixed host-only DomainWatcher callback from its live instance.

        This intentionally is not a general plugin RPC. The host-owned
        distribution must separately approve the migration or ownership port.
        """
        allowed = {
            "core.domain_migration": frozenset({
                "migration_import_plan", "migration_import_state",
                "migration_writer_state", "verify_import"}),
            "core.domain_ownership_provider": frozenset({"domain_ownership_provider"}),
        }
        source = self.sources.get(plugin_id)
        if (plugin_id != "domain-watcher" or not isinstance(hook, str)
                or source is None or self.states.get(plugin_id) != "enabled"
                or self._instances.get(plugin_id) is None):
            raise PluginError("domain plugin is not active")
        if not any(port in source.port_keys and hook in hooks
                   for port, hooks in allowed.items()):
            raise PluginError("domain plugin hook is not host-approved")
        plugin = self._instances[plugin_id][0]
        callback = getattr(plugin, hook, None)
        if not callable(callback):
            raise PluginError("domain plugin hook is unavailable")
        result = callback(*args)
        if hook == "verify_import":
            evidence_version = (getattr(result, "plugin_version", None)
                if not isinstance(result, Mapping) else result.get("plugin_version"))
            if evidence_version != source.manifest.version:
                raise PluginError("domain verifier version does not match approved manifest")
        return result

    def shutdown(self):
        for name, (plugin, context) in reversed(tuple(self._instances.items())):
            shutdown = getattr(plugin, "shutdown", None)
            if shutdown:
                shutdown(context)
            self.states[name] = "stopped"
