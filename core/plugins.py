"""Explicit, lazy plugin discovery and transactional registration for Core API v1."""
from dataclasses import dataclass, field
import re
import importlib
from flask import Blueprint, abort, request

from .contracts import (CORE_API_VERSION, AuthorizationRequest, CoreConfig,
                        CoreServices, PluginManifest)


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
    blueprints: list[tuple[Blueprint, dict]] = field(default_factory=list)
    menus: list[dict] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)


class PluginContext:
    """Restricted plugin-facing registration context; registration is staged."""
    def __init__(self, name, services, config, stage):
        self.name = name
        self.services = services
        self.config = config.for_plugin(name)
        self._stage = stage

    def add_blueprint(self, blueprint, **options):
        if not isinstance(blueprint, Blueprint):
            raise TypeError("plugin route registration requires a Flask Blueprint")
        permission = options.pop("permission", None)
        if not isinstance(permission, str) or not permission.strip():
            raise ValueError("every plugin blueprint requires a Core permission")
        services = self.services

        @blueprint.before_request
        def _core_authorization_guard():
            identity = services.identity.current_identity()
            if identity is None or not identity.authenticated:
                abort(401)
            client = services.client_context() if services.client_context else None
            args = request.view_args or {}
            hosting_id = args.get("hosting_id")
            hosting = (services.hosting_context(hosting_id)
                       if hosting_id is not None and services.hosting_context else None)
            decision = services.authorization.authorize(
                AuthorizationRequest(identity=identity, permission=permission, client=client,
                                     hosting=hosting, resource_id=args.get("resource_id")))
            if decision.allowed is not True:
                abort(403)
        self._stage.blueprints.append((blueprint, dict(options)))
        self._stage.permissions.append(permission)

    def add_menu_item(self, item):
        self._stage.menus.append(dict(item))

    def add_permission(self, permission):
        if not isinstance(permission, str) or not permission.strip():
            raise ValueError("permission must be a non-empty string")
        self._stage.permissions.append(permission)


class PluginManager:
    def __init__(self, app, services, config=None, *, trusted_plugins=()):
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
        parse(manifest.version)
        current, lower, upper = map(parse, (CORE_API_VERSION, manifest.api_min, manifest.api_max))
        if not lower <= current <= upper:
            raise PluginCompatibilityError(f"{manifest.name} requires Core API {manifest.api_min}..{manifest.api_max}; current {CORE_API_VERSION}")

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
                plugin.register(context)
                plugin.initialize(context)
            except PluginFatalError:
                raise
            except Exception as exc:
                self.states[name] = "failed"
                self.diagnostics[name] = {"code": "initialization_failed", "error_type": type(exc).__name__}
                failed.add(name)
                if plugin is not None:
                    try:
                        shutdown = getattr(plugin, "shutdown", None)
                        if shutdown:
                            shutdown(context)
                    except Exception:
                        pass
                try:
                    self.services.audit.emit("plugin_initialization_failed", {"plugin": name, "error_type": type(exc).__name__})
                except Exception:
                    pass
                continue
            # Flask blueprint commit errors abort Core construction instead of
            # returning an app with an unknowable partially registered surface.
            for blueprint, options in stage.blueprints:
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
            self.menus.extend(stage.menus)
            self.permissions.update(stage.permissions)
            self._instances[name] = (plugin, context)
            self.states[name] = "enabled"
            self.diagnostics[name] = {"code": "enabled"}
        return dict(self.states)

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
