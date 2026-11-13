"""Laboratory-only HTTP admission for typed plugin lifecycle requests.

The web process records approved intent only. It does not read wheel paths,
start a worker, invoke pip, import plugin code, or mutate the active composition.
"""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import hashlib
import hmac
import re

from flask import Blueprint, abort, current_app, jsonify, request
from werkzeug.exceptions import HTTPException

from .contracts import CORE_API_VERSION
from .plugin_lifecycle import (
    ApprovedArtifact,
    InstalledArtifact,
    LifecycleConflict,
    LifecycleValidationError,
    PluginLifecycleService,
    SQLitePluginLifecycleStore,
)
from .plugin_admin import _error, _no_store, _require_superadmin


_PREFIX = "/dashboard/admin/plugin-lifecycle"


def _validate_lab_store_path(app, store):
    if app.config.get("FLAREBO_LAB") != "1":
        raise ValueError("plugin lifecycle is restricted to an explicit lab host")
    raw_root = app.config.get("FLAREBO_PLUGIN_LIFECYCLE_ROOT")
    store_path = getattr(store, "path", None)
    if not isinstance(raw_root, (str, Path)) or not str(raw_root).strip():
        raise ValueError("plugin lifecycle requires an explicit lab root")
    root_input = Path(raw_root).expanduser()
    if not root_input.is_absolute():
        raise ValueError("plugin lifecycle lab root must be absolute")
    root = root_input.resolve(strict=False)
    if not root.is_dir() or not isinstance(store_path, Path):
        raise ValueError("plugin lifecycle requires a dedicated lab SQLite journal")
    resolved_store = store_path.resolve(strict=False)
    if resolved_store.name != "operations.sqlite" or resolved_store.parent != root:
        raise ValueError("plugin lifecycle journal must be operations.sqlite under its lab root")


def _operation_json(operation):
    """Expose a deliberately small, sanitized view of a journal row."""
    return {
        "operation_id": operation.operation_id,
        "plugin_id": operation.plugin_id,
        "action": operation.action,
        "state": operation.state,
        "revision": operation.revision,
        "artifact_id": operation.target_artifact_id,
        "source_artifact_id": operation.source_artifact_id,
        "version": operation.artifact_version,
        "sha256_prefix": (operation.artifact_sha256[:12]
                          if operation.artifact_sha256 else None),
        "result_artifact_id": operation.result_artifact_id,
        "error_code": operation.error_code,
        "created_at": operation.created_at,
        "updated_at": operation.updated_at,
    }


def _installed_snapshot(provider):
    snapshot = provider()
    if not isinstance(snapshot, Mapping) or any(
            not isinstance(key, str) or not isinstance(value, InstalledArtifact)
            or key != value.plugin_id for key, value in snapshot.items()):
        raise ValueError("host installed-artifact snapshot is invalid")
    return dict(snapshot)


def _lifecycle_actor_ref(identity):
    secret = current_app.secret_key
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    subject = getattr(identity, "subject_id", None)
    if not isinstance(secret, bytes) or len(secret) < 32:
        abort(503)
    if not isinstance(subject, str) or not subject:
        abort(403)
    digest = hmac.new(
        secret,
        b"47flare:g62:plugin-lifecycle:" + subject.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return "admin-" + digest


def prepare_core_plugin_lifecycle_admin(
        app, *, store, approved_artifacts, installed_provider,
        core_api_version=CORE_API_VERSION, event_subscription_store=None):
    """Validate host-owned lifecycle configuration before plugin activation.

    ``installed_provider`` must be a host-owned callable returning an immutable
    snapshot. The browser cannot supply installed state or a rollback history.
    Journal schema creation is never performed by registration or a request.
    """
    if not isinstance(store, SQLitePluginLifecycleStore):
        raise ValueError("plugin lifecycle requires an explicit host-owned journal")
    _validate_lab_store_path(app, store)
    if not callable(installed_provider):
        raise ValueError("plugin lifecycle requires a host-owned installed-state provider")
    if app.extensions.get("47flare.plugin_lifecycle.store") is not None:
        raise ValueError("a plugin lifecycle journal is already configured")
    artifacts = tuple(approved_artifacts)
    if not artifacts or any(not isinstance(item, ApprovedArtifact) for item in artifacts):
        raise ValueError("plugin lifecycle requires a non-empty host-approved artifact catalogue")
    event_revoker = None
    if event_subscription_store is not None:
        revoke = getattr(event_subscription_store, "revoke_plugin_subscriptions", None)
        if not callable(revoke):
            raise ValueError("plugin lifecycle event store cannot revoke subscriptions")
        event_revoker = lambda plugin_id, actor_ref: revoke(
            plugin_id, actor_ref=actor_ref)
    service = PluginLifecycleService(
        store=store, approved_artifacts=artifacts,
        core_api_version=core_api_version,
        event_subscription_revoker=event_revoker)
    app.extensions["47flare.plugin_lifecycle.store"] = store
    app.extensions["47flare.plugin_lifecycle.service"] = service
    app.extensions["47flare.plugin_lifecycle.installed_provider"] = installed_provider
    app.extensions["47flare.plugin_lifecycle.catalog"] = service.approved_artifacts
    app.extensions["47flare.plugin_lifecycle.enabled"] = True
    return True


def register_core_plugin_lifecycle_routes(
        app, *, store=None, approved_artifacts=(), installed_provider=None,
        core_api_version=CORE_API_VERSION, event_subscription_store=None):
    """Register typed, lab-only lifecycle endpoints after Core manager setup."""
    if store is None and "47flare.plugin_lifecycle.store" not in app.extensions:
        if approved_artifacts or installed_provider is not None:
            raise ValueError("plugin lifecycle inputs require an explicit host-owned journal")
        return False
    if store is not None:
        prepare_core_plugin_lifecycle_admin(
            app, store=store, approved_artifacts=approved_artifacts,
            installed_provider=installed_provider,
            core_api_version=core_api_version,
            event_subscription_store=event_subscription_store)
    if "47flare.plugin_manager" not in app.extensions:
        raise ValueError("plugin lifecycle requires the Core Plugin Manager")
    store = app.extensions["47flare.plugin_lifecycle.store"]
    service = app.extensions["47flare.plugin_lifecycle.service"]
    installed_provider = app.extensions["47flare.plugin_lifecycle.installed_provider"]

    proposed = {
        (_PREFIX + "/status", "GET"),
        (_PREFIX + "/operations", "GET"),
        (_PREFIX + "/plugins/<plugin_id>/operations", "POST"),
    }
    existing = {(rule.rule, method) for rule in app.url_map.iter_rules()
                for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
    if existing.intersection(proposed) or "core_plugin_lifecycle_admin" in app.blueprints:
        raise ValueError("plugin lifecycle route conflicts with the current application")

    blueprint = Blueprint("core_plugin_lifecycle_admin", __name__)

    @blueprint.get("/status")
    def lifecycle_status():
        _require_superadmin()
        try:
            csrf = current_app.extensions.get("47flare.csrf")
            csrf_token = csrf.token() if csrf is not None else None
            if not isinstance(csrf_token, str) or len(csrf_token) < 32:
                abort(503)
            installed = _installed_snapshot(installed_provider)
            applied_history = {}
            for operation in store.history(limit=500):
                if operation.state == "succeeded" and operation.result_artifact_id:
                    versions = applied_history.setdefault(operation.plugin_id, [])
                    if operation.result_artifact_id not in versions:
                        versions.append(operation.result_artifact_id)
            catalog = [{
                "artifact_id": item.artifact_id,
                "plugin_id": item.plugin_id,
                "version": item.version,
                "core_api_min": item.core_api_min,
                "core_api_max": item.core_api_max,
                "sha256_prefix": item.sha256[:12],
                "dependencies": [
                    {"plugin_id": dep.plugin_id, "version": dep.version}
                    for dep in item.dependencies
                ],
                "predecessor_artifact_id": item.predecessor_artifact_id,
            } for item in service.approved_artifacts.values()]
            payload = {
                "revision": store.revision(),
                "csrf": csrf_token,
                "catalog": catalog,
                "installed": [{
                    "plugin_id": item.plugin_id,
                    "artifact_id": item.artifact_id,
                    "version": item.version,
                    "enabled": item.enabled,
                } for item in installed.values()],
                "applied_history": applied_history,
                "operations_url": _PREFIX + "/operations",
            }
        except HTTPException:
            raise
        except Exception:
            return _error("plugin_lifecycle_unavailable", 503)
        return _no_store(jsonify(payload))

    @blueprint.get("/operations")
    def lifecycle_operations():
        _require_superadmin()
        raw_limit = request.args.get("limit", "50")
        if not re.fullmatch(r"[1-9][0-9]{0,2}", raw_limit) or int(raw_limit) > 200:
            return _error("invalid_limit", 400)
        try:
            entries = [_operation_json(item) for item in
                       store.history(limit=int(raw_limit))]
            payload = {"revision": store.revision(), "operations": entries}
        except Exception:
            return _error("plugin_lifecycle_unavailable", 503)
        return _no_store(jsonify(payload))

    @blueprint.post("/plugins/<plugin_id>/operations")
    def lifecycle_request(plugin_id):
        identity = _require_superadmin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or not csrf.validate_current_request():
            return _error("csrf_invalid", 400)
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {
                "action", "artifact_id", "expected_revision", "idempotency_key"}:
            return _error("invalid_request", 400)
        action = payload["action"]
        artifact_id = payload["artifact_id"]
        expected_revision = payload["expected_revision"]
        idempotency_key = payload["idempotency_key"]
        if (action not in {"install", "update", "rollback", "remove"}
                or (artifact_id is not None and not isinstance(artifact_id, str))
                or type(expected_revision) is not int or expected_revision < 0
                or not isinstance(idempotency_key, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{16,128}", idempotency_key) is None):
            return _error("invalid_request", 400)
        try:
            installed = _installed_snapshot(installed_provider)
            applied = [operation.result_artifact_id
                       for operation in store.history(limit=500)
                       if operation.state == "succeeded"
                       and operation.result_artifact_id is not None]
            operation = service.submit(
                plugin_id=plugin_id, action=action,
                target_artifact_id=artifact_id,
                expected_revision=expected_revision,
                installed=installed,
                actor_ref=_lifecycle_actor_ref(identity),
                idempotency_key=idempotency_key,
                previously_applied_artifact_ids=applied,
            )
            response = _operation_json(operation)
            response["journal_revision"] = store.revision()
        except LifecycleConflict:
            return _error("lifecycle_conflict", 409)
        except LifecycleValidationError:
            return _error("lifecycle_rejected", 409)
        except Exception:
            return _error("plugin_lifecycle_unavailable", 503)
        return _no_store(jsonify(response)), 202

    app.register_blueprint(blueprint, url_prefix=_PREFIX)
    return True
