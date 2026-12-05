"""Laboratory-only HTTP interface for host-owned plugin state changes.

This module never installs or executes code. It records desired state for a
future Core composition and reports the live manager state separately.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import re
from functools import wraps
from pathlib import Path

from flask import (Blueprint, abort, current_app, jsonify, render_template,
                   redirect, request, send_from_directory)
from werkzeug.exceptions import HTTPException

from .contracts import AuthorizationDecision, AuthorizationRequest
from .plugin_registry import PluginRegistry
from .plugin_state import PluginStateConflict, PluginStateValidationError
from .plugin_operation_lock import PluginOperationBusy, PluginOperationLock


_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_log = logging.getLogger(__name__)
_TEMPLATES = _PROJECT_ROOT / "templates"
_STATIC = _PROJECT_ROOT / "static"
_DISPLAY_NAMES = {
    "hosting": "Hosting",
    "filer": "Filer",
    "maily": "Maily",
    "sql-eler": "SQL-Eler",
    "ticker": "Ticker",
    "example": "Example",
}
_SAFE_DIAGNOSTICS = frozenset({
    "compatible", "disabled_by_configuration", "plugin_not_found",
    "core_api_incompatible", "dependency_not_enabled",
    "dependency_unavailable", "dependency_failed", "initialization_failed",
    "plugin_not_allowlisted",
})


def _manager():
    manager = current_app.extensions.get("47flare.plugin_manager")
    if manager is None:
        abort(503)
    return manager


def _store():
    store = current_app.extensions.get("47flare.plugin_state.store")
    if store is None:
        abort(503)
    return store


def _require_superadmin():
    manager = _manager()
    try:
        identity = manager.services.identity.current_identity()
    except Exception:
        abort(403)
    if identity is None or identity.authenticated is not True:
        abort(401)
    if identity.role != "superadmin":
        abort(403)
    try:
        decision = manager.services.authorization.authorize(
            AuthorizationRequest(identity=identity, permission="admin:plugins"))
    except Exception:
        abort(403)
    if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
        abort(403)
    return identity


def _source_catalog(manager):
    # Only IDs approved by the host can be managed. A package cannot opt itself
    # into this list by declaring an arbitrary entry point.
    catalog_ids = set(manager.trusted_plugins)
    catalog_ids.update(manager.sources)
    dependencies = {}
    for plugin_id in catalog_ids:
        source = manager.sources.get(plugin_id)
        dependencies[plugin_id] = tuple(source.manifest.dependencies) if source else ()
    # Keep declared-but-untrusted dependencies represented so the store rejects
    # incomplete host metadata instead of silently dropping a dependency.
    for values in tuple(dependencies.values()):
        for dependency in values:
            dependencies.setdefault(dependency, ())
    return tuple(sorted(catalog_ids)), dependencies


def _current_state(manager, plugin_id):
    state = manager.states.get(plugin_id)
    if state == "enabled":
        return "active"
    if state in {"disabled", "stopped"}:
        return "disabled"
    if state == "incompatible":
        return "incompatible"
    if state in {"dependency_failed"}:
        return "dependency_missing"
    if state in {"failed", "untrusted"}:
        return "error"
    return "missing"


def _applied_state(store, plugin_id, manager=None):
    composition_id = current_app.extensions.get("47flare.plugin_state.composition_id")
    manager_composition_id = getattr(manager, "applied_composition_id", None)
    if composition_id is None:
        composition_id = manager_composition_id
    elif (manager_composition_id is not None
          and manager_composition_id != composition_id):
        _log.warning("plugin_applied_composition_unknown", extra={
            "plugin_id": plugin_id,
            "reason": "runtime_composition_disagreement",
            "app_composition_prefix": composition_id[:8]
                if isinstance(composition_id, str) else None,
            "manager_composition_prefix": manager_composition_id[:8]
                if isinstance(manager_composition_id, str) else None,
        })
        return "unknown"
    if not isinstance(composition_id, str) or not composition_id:
        _log.warning("plugin_applied_composition_unknown", extra={
            "plugin_id": plugin_id, "reason": "runtime_composition_missing"})
        return "unknown"
    applied = store.applied(plugin_id)
    if not isinstance(applied, dict):
        _log.warning("plugin_applied_composition_unknown", extra={
            "plugin_id": plugin_id, "reason": "applied_record_missing"})
        return "unknown"
    if applied.get("composition_id") != composition_id:
        stored_composition_id = applied.get("composition_id")
        _log.warning("plugin_applied_composition_unknown", extra={
            "plugin_id": plugin_id,
            "reason": "runtime_composition_mismatch",
            "runtime_composition_prefix": composition_id[:8],
            "applied_composition_prefix": stored_composition_id[:8]
                if isinstance(stored_composition_id, str) else None,
        })
        return "unknown"
    value = applied.get("enabled")
    if type(value) is not bool:
        _log.warning("plugin_applied_composition_unknown", extra={
            "plugin_id": plugin_id, "reason": "applied_value_invalid"})
        return "unknown"
    return "enabled" if value else "disabled"


def _plugin_rows(manager, store):
    catalog_ids, _dependencies = _source_catalog(manager)
    registry = PluginRegistry(tuple(manager.sources.values()))
    rows = []
    for plugin_id in catalog_ids:
        source = manager.sources.get(plugin_id)
        current = _current_state(manager, plugin_id)
        persisted = store.get(plugin_id)
        # Revision zero means no administrator has overridden the host's
        # original composition; report that live host default faithfully.
        desired_enabled = (persisted.enabled if persisted.revision > 0
                           else manager.states.get(plugin_id) == "enabled")
        applied = _applied_state(store, plugin_id, manager)
        diagnostic = manager.diagnostics.get(plugin_id, {})
        diagnostic_code = diagnostic.get("code") if isinstance(diagnostic, dict) else None
        if diagnostic_code not in _SAFE_DIAGNOSTICS:
            diagnostic_code = None
        state = "enabled" if desired_enabled else "disabled"
        metadata = registry.describe(plugin_id, state=current) if source else None
        rows.append({
            "id": plugin_id,
            "display_name": _DISPLAY_NAMES.get(plugin_id, plugin_id),
            "version": source.manifest.version if source else None,
            "installed": source is not None,
            "compatibility": ("incompatible" if current == "incompatible"
                              else "compatible" if source else "unknown"),
            "dependencies": list(source.manifest.dependencies) if source else [],
            "dependencies_known": source is not None,
            "status": {"current": current, "desired": state, "applied": applied},
            "revision": persisted.revision,
            "pending": state != applied,
            "diagnostic": diagnostic_code,
            "manifest": metadata,
        })
    return rows


def _safe_actor_id(identity):
    secret = current_app.secret_key
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, bytes) or len(secret) < 32:
        abort(503)
    subject = identity.subject_id
    if not isinstance(subject, str) or not subject:
        abort(403)
    digest = hmac.new(secret, b"47flare:g61:plugin-admin:" + subject.encode("utf-8"),
                      hashlib.sha256).hexdigest()
    return "admin-" + digest


def _no_store(response):
    response = current_app.make_response(response)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _error(code, status):
    response = jsonify({"error": code})
    response.status_code = status
    return _no_store(response)


def validate_plugin_state_lab_path(app, state_store):
    """Require a dedicated state DB under an explicit lab or standalone root."""
    standalone_root = app.extensions.get("47flare.standalone.root")
    if app.config.get("FLAREBO_LAB") == "1":
        raw_root = app.config.get("FLAREBO_PLUGIN_STATE_ROOT")
    elif standalone_root is not None:
        raw_root = standalone_root
    else:
        raise ValueError("plugin state store requires an explicit lab or standalone host")
    store_path = getattr(state_store, "path", None)
    if not isinstance(raw_root, (str, Path)) or not str(raw_root).strip():
        raise ValueError("plugin state store requires an explicit lab root")
    root_input = Path(raw_root).expanduser()
    if not root_input.is_absolute():
        raise ValueError("plugin state lab root must be absolute")
    root = root_input.resolve(strict=False)
    if not root.is_dir() or not isinstance(store_path, Path):
        raise ValueError("plugin state store must use a dedicated lab SQLite file")
    resolved_store = store_path.resolve(strict=False)
    if (resolved_store.name != "plugin-state.sqlite"
            or resolved_store.parent != root
            or resolved_store == root):
        raise ValueError("plugin state database must be plugin-state.sqlite under its lab root")


def _composition_defaults(manager, catalog_ids):
    # For never-overridden IDs, the running composition is the source of the
    # host's original default. Persisted desired rows always win in the store.
    return {plugin_id: manager.states.get(plugin_id) == "enabled"
            for plugin_id in catalog_ids}


def _serialize_plugin_operation(view):
    """Serialize authorized desired-state changes with composition/worker work."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        # Reject unauthenticated/CSRF-invalid requests before contending on the
        # host lock, avoiding both information leakage and lock starvation.
        _require_superadmin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or not csrf.validate_current_request():
            return _error("csrf_invalid", 400)
        root = current_app.extensions.get("47flare.standalone.root")
        if root is None:
            state_store = current_app.extensions.get("47flare.plugin_state.store")
            store_path = getattr(state_store, "path", None)
            if isinstance(store_path, Path):
                root = store_path.parent
        if root is None:
            return _error("plugin_operation_lock_unavailable", 503)
        try:
            from contextlib import nullcontext
            from .deployment_lock import deployment_lock
            production_root = Path("/opt/47flare-core-standalone/instance").resolve()
            global_guard = (deployment_lock("shared", timeout=0)
                            if Path(root).resolve() == production_root else nullcontext())
            with global_guard:
                with PluginOperationLock(
                        root, timeout=0, owner="plugin_admin_mutation").exclusive():
                    return view(*args, **kwargs)
        except PluginOperationBusy:
            return _error("plugin_operation_busy", 409)
        except (OSError, ValueError):
            return _error("plugin_operation_lock_unavailable", 503)
        except Exception as exc:
            if getattr(exc, "code", None) == "deployment_lock_busy":
                return _error("plugin_operation_busy", 409)
            if getattr(exc, "code", None) in {
                    "deployment_lock_unavailable", "deployment_lock_invalid",
                    "deployment_lock_group_unavailable", "deployment_lock_parent_invalid"}:
                return _error("plugin_operation_lock_unavailable", 503)
            raise
    return wrapped


def register_core_plugin_admin_routes(app, *, state_store):
    """Add Superadmin plugin controls to an explicit lab or standalone host.

    Schema creation is intentionally absent here. The host must construct and
    initialize a dedicated synthetic store before composing the application.
    """
    standalone_root = app.extensions.get("47flare.standalone.root")
    if (app.config.get("FLAREBO_LAB") != "1" and standalone_root is None):
        raise ValueError("plugin administration requires an explicit lab or standalone host")
    validate_plugin_state_lab_path(app, state_store)
    required = ("get", "list", "applied", "history", "request_state",
                "snapshot", "record_applied_snapshot")
    if state_store is None or any(not callable(getattr(state_store, item, None))
                                  for item in required):
        raise ValueError("plugin administration requires an explicit host-owned state store")
    if "47flare.plugin_manager" not in app.extensions:
        raise ValueError("plugin administration requires the Core Plugin Manager")
    manager = app.extensions["47flare.plugin_manager"]
    if standalone_root is not None:
        approved = set(app.extensions.get("47flare.standalone.plugin_catalog", ()))
        if set(manager.trusted_plugins) != approved or set(manager.sources) != approved:
            raise ValueError("standalone Plugin Manager catalog differs from host approvals")
        if not approved:
            return _register_standalone_plugin_admin_read_only(app, state_store)
    if not _TEMPLATES.joinpath("admin_plugins.html").is_file():
        raise ValueError("plugin administration template is unavailable")
    if not _STATIC.joinpath("admin_plugins.js").is_file():
        raise ValueError("plugin administration asset is unavailable")
    if "47flare.plugin_state.store" in app.extensions:
        raise ValueError("a plugin state store is already configured")

    proposed = {
        ("/dashboard/admin/plugins", "GET"),
        ("/dashboard/admin/plugins.js", "GET"),
        ("/dashboard/admin/plugins/<plugin_id>/state", "POST"),
        ("/dashboard/admin/plugins/<plugin_id>/history", "GET"),
        ("/dashboard/admin/plugins/<plugin_id>/settings", "GET"),
        ("/dashboard/admin/plugins/<plugin_id>/settings", "POST"),
    }
    existing = {(rule.rule, method) for rule in app.url_map.iter_rules()
                for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
    if (existing.intersection(proposed)
            or "core_plugin_admin" in app.blueprints
            or "core_plugin_admin_js" in app.view_functions):
        raise ValueError("plugin administration route conflicts with the current application")

    blueprint = Blueprint("core_plugin_admin", __name__,
                          template_folder=str(_TEMPLATES))

    @blueprint.get("/plugins")
    def plugins_page():
        _require_superadmin()
        manager = _manager()
        store = _store()
        try:
            token_provider = current_app.extensions.get("47flare.csrf")
            token = token_provider.token() if token_provider else None
            if not isinstance(token, str) or len(token) < 32:
                abort(503)
            data = {"plugins": _plugin_rows(manager, store), "csrf": token}
        except HTTPException:
            raise
        except Exception:
            return _error("plugin_state_unavailable", 503)
        return _no_store(render_template("admin_plugins.html", plugin_admin_data=data,
                                         csrf=token))

    @blueprint.get("/plugins/<plugin_id>/history")
    def plugin_history(plugin_id):
        _require_superadmin()
        manager = _manager()
        catalog_ids, _dependencies = _source_catalog(manager)
        if plugin_id not in catalog_ids:
            return _error("unknown_plugin", 404)
        raw_limit = request.args.get("limit", "20")
        if not re.fullmatch(r"[1-9][0-9]{0,2}", raw_limit):
            return _error("invalid_limit", 400)
        limit = int(raw_limit)
        if limit > 500:
            return _error("invalid_limit", 400)
        try:
            events = _store().history(limit=limit, plugin_id=plugin_id)
        except Exception:
            return _error("plugin_state_unavailable", 503)
        entries = []
        for event in events:
            entries.append({
                "plugin_id": plugin_id,
                "created_at": event.get("created_at"),
                "actor_id": event.get("actor_id"),
                "action": event.get("action"),
                "previous_state": ("enabled" if event.get("previous_enabled") else "disabled"),
                "desired_state": "enabled" if event.get("enabled") else "disabled",
                "applied_state": ("enabled" if event.get("applied_enabled") is True
                                  else "disabled" if event.get("applied_enabled") is False
                                  else "unknown"),
                "status": event.get("result", "pending"),
                "result": event.get("result", "pending"),
                "error": event.get("error_code"),
                "revision": event.get("revision"),
                "version": event.get("plugin_version"),
            })
        return _no_store(jsonify({"entries": entries}))

    _register_configuration_views(blueprint)

    @blueprint.post("/plugins/<plugin_id>/state")
    @_serialize_plugin_operation
    def request_plugin_state(plugin_id):
        identity = _require_superadmin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or not csrf.validate_current_request():
            return _error("csrf_invalid", 400)
        manager = _manager()
        store = _store()
        catalog_ids, dependencies = _source_catalog(manager)
        if plugin_id not in catalog_ids:
            return _error("unknown_plugin", 404)
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("invalid_request", 400)
        enabled = payload.get("enabled")
        expected_revision = payload.get("expected_revision")
        idempotency_key = payload.get("idempotency_key")
        if (type(enabled) is not bool or type(expected_revision) is not int
                or not isinstance(idempotency_key, str)
                or not 8 <= len(idempotency_key) <= 128):
            return _error("invalid_request", 400)
        source = manager.sources.get(plugin_id)
        current = manager.states.get(plugin_id)
        if enabled and (source is None or current == "incompatible"):
            return _error("plugin_unavailable", 409)
        if not enabled and current == "enabled":
            owners = getattr(manager, "permission_owners", {})
            plugin_permissions = [permission for permission, ids in owners.items()
                                  if plugin_id in ids]
            lifecycle = getattr(manager.services, "plugin_permission_lifecycle", None)
            if plugin_permissions and (lifecycle is None or not callable(
                    getattr(lifecycle, "revoke_plugin_permissions", None))):
                return _error("plugin_permission_revocation_unavailable", 503)
            try:
                if plugin_permissions:
                    lifecycle.revoke_plugin_permissions(plugin_id, _safe_actor_id(identity))
            except Exception:
                return _error("plugin_permission_revocation_unavailable", 503)
        dependency_defaults = {
            name for name, enabled_by_host in _composition_defaults(
                manager, catalog_ids).items() if enabled_by_host
        }
        try:
            change = store.request_state(
                plugin_id=plugin_id,
                enabled=enabled,
                expected_revision=expected_revision,
                idempotency_key=idempotency_key,
                actor_id=_safe_actor_id(identity),
                request_id="req-" + hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest(),
                dependencies=dependencies,
                default_enabled=dependency_defaults,
                plugin_version=source.manifest.version if source else "",
            )
        except PluginStateConflict:
            return _error("state_conflict", 409)
        except PluginStateValidationError:
            return _error("state_rejected", 409)
        except Exception:
            return _error("plugin_state_unavailable", 503)
        desired = "enabled" if change.state.enabled else "disabled"
        applied = _applied_state(store, plugin_id, manager)
        result = "pending" if desired != applied else "applied"
        return _no_store(jsonify({
            "plugin_id": plugin_id,
            "changed": change.changed,
            "desired_state": desired,
            "applied_state": applied,
            "status": result,
            "revision": change.state.revision,
        }))

    app.extensions["47flare.plugin_state.store"] = state_store
    app.register_blueprint(blueprint, url_prefix="/dashboard/admin")

    def plugins_javascript():
        _require_superadmin()
        return _no_store(send_from_directory(_STATIC, "admin_plugins.js",
                                              mimetype="application/javascript"))

    app.add_url_rule("/dashboard/admin/plugins.js", "core_plugin_admin_js",
                     plugins_javascript, methods=["GET"])
    app.extensions["47flare.plugin_admin.enabled"] = True
    return True


def _register_standalone_plugin_admin_read_only(app, state_store):
    """Expose the existing Plugin Manager empty state without mutation APIs."""
    if not _TEMPLATES.joinpath("admin_plugins.html").is_file():
        raise ValueError("plugin administration template is unavailable")
    if not _STATIC.joinpath("admin_plugins.js").is_file():
        raise ValueError("plugin administration asset is unavailable")
    proposed = {("/dashboard/admin/plugins", "GET"),
                ("/dashboard/admin/plugins.js", "GET"),
                ("/dashboard/admin/plugins/<plugin_id>/settings", "GET"),
                ("/dashboard/admin/plugins/<plugin_id>/settings", "POST")}
    existing = {(rule.rule, method) for rule in app.url_map.iter_rules()
                for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
    if (existing.intersection(proposed)
            or "core_plugin_admin" in app.blueprints
            or "core_plugin_admin_js" in app.view_functions):
        raise ValueError("standalone Plugin Manager route conflicts with the Core application")
    blueprint = Blueprint("core_plugin_admin", __name__,
                          template_folder=str(_TEMPLATES))

    @blueprint.get("/plugins")
    def plugins_page():
        _require_superadmin()
        try:
            token_provider = current_app.extensions.get("47flare.csrf")
            token = token_provider.token() if token_provider else None
            if not isinstance(token, str) or len(token) < 32:
                abort(503)
            data = {"plugins": [], "csrf": token}
        except HTTPException:
            raise
        except Exception:
            return _error("plugin_state_unavailable", 503)
        return _no_store(render_template("admin_plugins.html", plugin_admin_data=data,
                                         csrf=token, plugin_admin_read_only=True))

    _register_configuration_views(blueprint)

    app.extensions["47flare.plugin_state.store"] = state_store
    app.register_blueprint(blueprint, url_prefix="/dashboard/admin")

    def plugins_javascript():
        _require_superadmin()
        return _no_store(send_from_directory(_STATIC, "admin_plugins.js",
                                              mimetype="application/javascript"))

    app.add_url_rule("/dashboard/admin/plugins.js", "core_plugin_admin_js",
                     plugins_javascript, methods=["GET"])
    app.extensions["47flare.plugin_admin.enabled"] = True
    app.extensions["47flare.plugin_admin.read_only"] = True
    return True


def _register_configuration_views(blueprint):
    """Core-rendered per-plugin settings; plugin code never owns these routes."""
    @blueprint.get("/plugins/<plugin_id>/settings")
    def plugin_settings(plugin_id):
        identity = _require_superadmin()
        manager = _manager()
        source = manager.sources.get(plugin_id)
        if source is None or manager.states.get(plugin_id) != "enabled":
            abort(404)
        fields = tuple(source.manifest.configuration_schema)
        if not fields:
            abort(404)
        store = current_app.extensions.get("47flare.plugin_configuration.store")
        if store is None:
            abort(503)
        try:
            values, secret_set = store.admin_snapshot(plugin_id, fields)
            history = store.history(plugin_id, limit=20)
            token_provider = current_app.extensions.get("47flare.csrf")
            csrf = token_provider.token() if token_provider else None
            if not isinstance(csrf, str) or len(csrf) < 32:
                abort(503)
        except HTTPException:
            raise
        except Exception:
            return _error("plugin_configuration_unavailable", 503)
        language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        return _no_store(render_template(
            "plugin_settings.html", plugin_id=plugin_id, plugin_name=plugin_id,
            fields=fields, values=values, secret_set=secret_set, csrf=csrf,
            history=history, language=language, saved=request.args.get("saved") == "1",
            error=None, form_values=None,))

    @blueprint.post("/plugins/<plugin_id>/settings")
    def save_plugin_settings(plugin_id):
        identity = _require_superadmin()
        csrf_provider = current_app.extensions.get("47flare.csrf")
        if csrf_provider is None or not csrf_provider.validate_current_request():
            return _error("csrf_invalid", 400)
        manager = _manager()
        source = manager.sources.get(plugin_id)
        if source is None or manager.states.get(plugin_id) != "enabled":
            abort(404)
        fields = tuple(source.manifest.configuration_schema)
        if not fields:
            abort(404)
        store = current_app.extensions.get("47flare.plugin_configuration.store")
        if store is None:
            abort(503)
        submitted = {}
        clear_secrets = []
        try:
            for field in fields:
                key = field["key"]
                raw = request.form.get(key)
                if field["type"] == "boolean":
                    if raw not in {"true", "false"}:
                        raise ValueError("invalid_boolean_setting")
                    submitted[key] = raw == "true"
                elif field["type"] == "integer":
                    submitted[key] = int(raw) if raw not in (None, "") else None
                elif field["type"] == "number":
                    submitted[key] = float(raw) if raw not in (None, "") else None
                else:
                    submitted[key] = raw if raw is not None else ("" if field["secret"] else "")
                if field["secret"] and request.form.get("clear_" + key) == "1":
                    clear_secrets.append(key)
            changed = tuple(sorted(set(submitted) | set(clear_secrets)))
            manager.services.audit.emit("plugin_configuration_change_requested", {
                "plugin": plugin_id,
                "actor_ref": _safe_actor_id(identity),
            })
            changed = store.save(plugin_id, fields, submitted, clear_secrets,
                                 actor_ref=_safe_actor_id(identity))
            try:
                manager.services.audit.emit("plugin_configuration_changed", {
                    "plugin": plugin_id, "setting_count": len(changed),
                    "actor_ref": _safe_actor_id(identity),
                })
            except Exception:
                # The request event is durable where the host audit sink is durable;
                # never log submitted values or conceal a successful write with a 500.
                pass
        except (ValueError, TypeError):
            try:
                values, secret_set = store.admin_snapshot(plugin_id, fields)
                history = store.history(plugin_id, limit=20)
                token = csrf_provider.token()
            except Exception:
                return _error("plugin_configuration_unavailable", 503)
            language = request.accept_languages.best_match(["pt", "en"]) or "pt"
            return _no_store(current_app.make_response((render_template(
                "plugin_settings.html", plugin_id=plugin_id, plugin_name=plugin_id,
                fields=fields, values=values, secret_set=secret_set, csrf=token,
                history=history, language=language, saved=False, error="invalid_configuration",
                form_values=None,), 400)))
        except Exception:
            return _error("plugin_configuration_unavailable", 503)
        response = current_app.make_response(redirect(
            f"/dashboard/admin/plugins/{plugin_id}/settings?saved=1", code=303))
        return _no_store(response)
