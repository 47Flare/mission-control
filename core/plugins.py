"""Explicit, lazy plugin discovery and staged registration for Core API v1."""
from dataclasses import dataclass, field
from collections.abc import Mapping
import re
import importlib
from flask import Blueprint, abort, request

from .contracts import (CORE_API_VERSION, AuthorizationDecision, AuthorizationRequest, CoreConfig,
                        CoreServices, PluginManifest)
from .csrf import MUTATING_METHODS, SAFE_METHODS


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


@dataclass(frozen=True)
class PluginSource:
    manifest: PluginManifest
    loader: object


def lazy_module_factory(module_name, factory_name="create_plugin"):
    """Return a loader that imports only when an explicitly enabled plugin loads."""
    def load():
        module = importlib.import_module(module_name)
        factory = getattr(module, factory_name)
        return factory()
    return load


@dataclass
class _Staged:
    blueprints: list[tuple[Blueprint, dict, str]] = field(default_factory=list)
    menus: list[dict] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)


class PluginContext:
    """Restricted plugin-facing registration context; registration is staged."""
    def __init__(self, name, services, config, stage):
        self.name = name
        self.services = services
        self.config = config.for_plugin(name)
        self.secrets = getattr(services, "secrets", None)
        self._stage = stage

    def add_blueprint(self, blueprint, **options):
        if not isinstance(blueprint, Blueprint):
            raise TypeError("plugin route registration requires a Flask Blueprint")
        permission = options.pop("permission", None)
        self.add_permission(permission)
        self._stage.blueprints.append((blueprint, dict(options), permission))

    def add_menu_item(self, item):
        if not isinstance(item, Mapping) or not all(
                key in item for key in ("key", "label", "endpoint", "permission")):
            raise ValueError("menu item requires key, label, endpoint, and permission")
        label = item["label"]
        if not isinstance(label, Mapping) or not all(
                isinstance(label.get(language), str) for language in ("pt", "en")):
            raise ValueError("menu labels require Portuguese and English text")
        self.add_permission(item["permission"])
        self._stage.menus.append(dict(item))

    def add_permission(self, permission):
        if not isinstance(permission, str) or not re.fullmatch(
                r"[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*", permission):
            raise ValueError("permission must use canonical module:action syntax")
        self._stage.permissions.append(permission)


class PluginManager:
    def __init__(self, app, services, config=None, *, trusted_plugins=(), csrf_protector=None):
        self.app = app
        self.services = services
        self.config = config or CoreConfig()
        self.trusted_plugins = frozenset(trusted_plugins)
        self.sources = {}
        self._seen = set()
        self.states = {}
        self.diagnostics = {}
        self.menus = []
        self.permissions = set()
        self._instances = {}
        self._disabled = set()
        if csrf_protector is None:
            raise ValueError("Core requires a CSRF protector")
        self.csrf = csrf_protector
        self._route_policies = {}
        # Registered before plugins: a plugin blueprint hook cannot short-circuit
        # this host-level authorization and CSRF guard.
        app.before_request(self._guard_plugin_request)

    def _guard_plugin_request(self):
        permission = self._route_policies.get(request.endpoint)
        if permission is None:
            return None
        requires_csrf = request.method in MUTATING_METHODS or request.method not in SAFE_METHODS
        if requires_csrf and not self.csrf.validate_current_request():
            abort(400, description="CSRF validation failed")
        try:
            identity = self.services.identity.current_identity()
        except Exception:
            abort(403)
        if identity is None or identity.authenticated is not True:
            abort(401)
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

    def _validate_stage(self, name, stage):
        names = [blueprint.name for blueprint, _, _ in stage.blueprints]
        if len(set(names)) != len(names) or any(item in self.app.blueprints for item in names):
            raise PluginFatalError(f"duplicate blueprint name in plugin {name}")
        keys = [item["key"] for item in stage.menus]
        existing_keys = {item["key"] for item in self.menus}
        if (any(not isinstance(key, str) or not key for key in keys)
                or len(set(keys)) != len(keys) or existing_keys.intersection(keys)):
            raise PluginFatalError(f"invalid or duplicate menu key in plugin {name}")
        for item in stage.menus:
            if item["permission"] not in stage.permissions:
                raise PluginFatalError(f"menu permission not registered by plugin {name}")
            if not isinstance(item["endpoint"], str) or "." not in item["endpoint"]:
                raise PluginFatalError(f"invalid menu endpoint in plugin {name}")
            if not any(item["endpoint"].startswith(blueprint.name + ".")
                       for blueprint, _, _ in stage.blueprints):
                raise PluginFatalError(f"menu endpoint is outside plugin blueprints for {name}")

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
        """Load enabled plugins only, isolate initialization failures per plugin."""
        failed = set()
        enabled = set(enabled)
        for name, state in tuple(self.states.items()):
            if name not in enabled and state == "discovered":
                self.states[name] = "disabled"
        enabled -= self._disabled
        for name in set(enabled) - self.sources.keys():
            if self.states.get(name) != "untrusted":
                self.states[name] = "missing"
                self.diagnostics[name] = {"code": "plugin_not_found"}
        for name in self._order(enabled):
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
            context = PluginContext(name, self.services, self.config, stage)
            plugin = None
            try:
                loader = self.sources[name].loader
                plugin = loader() if callable(loader) else loader.load()
                if not all(callable(getattr(plugin, method, None))
                           for method in ("register", "initialize", "shutdown")):
                    raise PluginInitializationError("plugin lifecycle is incomplete")
                plugin.register(context)
                self._validate_stage(name, stage)
                plugin.initialize(context)
            except PluginFatalError:
                self._shutdown_plugin(plugin, context)
                raise
            except Exception as exc:
                self.states[name] = "failed"
                self.diagnostics[name] = {"code": "initialization_failed", "error_type": type(exc).__name__}
                failed.add(name)
                self._shutdown_plugin(plugin, context)
                try:
                    self.services.audit.emit("plugin_initialization_failed", {"plugin": name, "error_type": type(exc).__name__})
                except Exception:
                    pass
                continue
            # Flask blueprint commit errors abort Core construction instead of
            # returning an app with an unknowable partially registered surface.
            for blueprint, options, permission in stage.blueprints:
                try:
                    self.app.register_blueprint(blueprint, **options)
                except Exception as exc:
                    try:
                        shutdown = getattr(plugin, "shutdown", None)
                        if shutdown:
                            shutdown(context)
                    except Exception:
                        pass
                    raise PluginFatalError(
                        f"unsafe route registration for trusted plugin {name}"
                    ) from exc
                endpoints = [endpoint for endpoint in self.app.view_functions
                             if endpoint.startswith(blueprint.name + ".")]
                if not endpoints:
                    raise PluginFatalError(f"plugin {name} registered an empty blueprint")
                for endpoint in endpoints:
                    if endpoint in self._route_policies:
                        raise PluginFatalError(f"duplicate plugin route policy for {endpoint}")
                    self._route_policies[endpoint] = permission
            registered_endpoints = set(self.app.view_functions)
            for item in stage.menus:
                if item["endpoint"] not in registered_endpoints:
                    self._shutdown_plugin(plugin, context)
                    raise PluginFatalError(f"menu endpoint not registered for plugin {name}")
            self.menus.extend(stage.menus)
            self.permissions.update(stage.permissions)
            self._instances[name] = (plugin, context)
            self.states[name] = "enabled"
            self.diagnostics[name] = {"code": "enabled"}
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

    def shutdown(self):
        for name, (plugin, context) in reversed(tuple(self._instances.items())):
            shutdown = getattr(plugin, "shutdown", None)
            if shutdown:
                shutdown(context)
            self.states[name] = "stopped"
