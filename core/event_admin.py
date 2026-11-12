"""Opt-in Core administration for manifest-declared event subscriptions."""
from __future__ import annotations

from collections.abc import Mapping
import re
from types import MappingProxyType

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException

from .contracts import AuthorizationDecision, AuthorizationRequest
from .events import CoreEventError
from .plugin_admin import _safe_actor_id
from .plugin_registry import PluginRegistry


_PLUGIN_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_EVENT_TYPE = re.compile(
    r"(?:core|[a-z][a-z0-9-]{0,62})(?:\.[a-z][a-z0-9_-]{0,62}){1,5}\Z")


def _admin_identity():
    manager = current_app.extensions.get("47flare.plugin_manager")
    if manager is None:
        abort(503)
    try:
        identity = manager.services.identity.current_identity()
        decision = manager.services.authorization.authorize(
            AuthorizationRequest(identity=identity, permission="admin:plugins"))
    except Exception:
        abort(403)
    if identity is None or identity.authenticated is not True:
        abort(401)
    if identity.role != "superadmin" or not isinstance(decision, AuthorizationDecision) \
            or decision.allowed is not True:
        abort(403)
    return identity


def _no_store(response):
    response = current_app.make_response(response)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _catalog(manager, approved, snapshot):
    registry = PluginRegistry(tuple(manager.sources.values()))
    current_by_plugin = {}
    for item in snapshot:
        if item["enabled"]:
            current_by_plugin.setdefault(item["plugin_id"], set()).add(item["event_type"])
    rows = []
    for plugin_id, source in sorted(manager.sources.items()):
        if plugin_id not in manager.trusted_plugins:
            continue
        metadata = registry.describe(plugin_id, state=manager.states.get(plugin_id, "missing"))
        declared = tuple(metadata["event_subscriptions"])
        allowed = approved.get(plugin_id, frozenset())
        rows.append({
            "plugin_id": plugin_id,
            "state": manager.states.get(plugin_id, "missing"),
            "declared": declared,
            "approved": tuple(value for value in declared if value in allowed),
            "unapproved": tuple(value for value in declared if value not in allowed),
            "current_unlisted": tuple(sorted(current_by_plugin.get(plugin_id, set())
                - set(declared))),
        })
    return rows


def validate_event_subscription_admin_config(event_store, approved_event_subscriptions):
    """Validate and freeze host capabilities before plugin code is mounted."""
    if event_store is None or any(not callable(getattr(event_store, name, None))
            for name in ("reconcile_subscriptions", "subscription_snapshot",
                         "subscription_history")):
        raise ValueError("event subscription administration requires a Core Event Store")
    if not isinstance(approved_event_subscriptions, Mapping):
        raise ValueError("event subscription administration requires a host allowlist")
    approved = {}
    for plugin_id, event_types in approved_event_subscriptions.items():
        if (not isinstance(plugin_id, str) or _PLUGIN_ID.fullmatch(plugin_id) is None
                or not isinstance(event_types, (set, frozenset, tuple, list))):
            raise ValueError("invalid event subscription allowlist")
        values = tuple(event_types)
        if (any(not isinstance(value, str) or _EVENT_TYPE.fullmatch(value) is None
                for value in values)
                or len(values) != len(set(values))):
            raise ValueError("invalid event subscription allowlist")
        approved[plugin_id] = frozenset(values)
    return MappingProxyType(approved)


def register_core_event_subscription_admin_routes(
        app, *, event_store, approved_event_subscriptions):
    """Mount explicit, audited subscription management for a lab/standalone host.

    This registration never initializes the store, mutates subscriptions, or
    dispatches events. The host must initialize schema and provide an independent
    per-plugin event type allowlist before opting in.
    """
    if (app.config.get("FLAREBO_LAB") != "1"
            and "47flare.standalone.root" not in app.extensions):
        raise ValueError("event subscription administration requires an explicit host")
    approved = validate_event_subscription_admin_config(
        event_store, approved_event_subscriptions)

    paths = {("/dashboard/admin/event-subscriptions", "GET"),
             ("/dashboard/admin/event-subscriptions/<plugin_id>", "POST")}
    existing = {(rule.rule, method) for rule in app.url_map.iter_rules()
                for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
    if (existing.intersection(paths)
            or "core_event_subscription_admin" in app.blueprints):
        raise ValueError("event subscription administration route conflict")
    if "47flare.plugin_manager" not in app.extensions:
        raise ValueError("event subscription administration requires Plugin Manager")

    blueprint = Blueprint("core_event_subscription_admin", __name__)

    @blueprint.get("/event-subscriptions")
    def event_subscriptions_page():
        _admin_identity()
        manager = current_app.extensions["47flare.plugin_manager"]
        try:
            token_provider = current_app.extensions.get("47flare.csrf")
            token = token_provider.token() if token_provider else None
            if not isinstance(token, str) or len(token) < 32:
                abort(503)
            snapshot = event_store.subscription_snapshot()
            rows = _catalog(manager, approved, snapshot)
            history = event_store.subscription_history(limit=100)
            states = {f"{row['plugin_id']}:{row['event_type']}": bool(row["enabled"])
                      for row in snapshot}
            return _no_store(render_template(
                "admin_event_subscriptions.html", rows=rows,
                subscriptions=snapshot, subscription_states=states,
                history=history, csrf=token))
        except HTTPException:
            raise
        except Exception:
            abort(503)

    @blueprint.post("/event-subscriptions/<plugin_id>")
    def update_event_subscriptions(plugin_id):
        identity = _admin_identity()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or not csrf.validate_current_request():
            abort(400)
        manager = current_app.extensions["47flare.plugin_manager"]
        source = manager.sources.get(plugin_id)
        if (source is None or plugin_id not in manager.trusted_plugins):
            abort(404)
        metadata = PluginRegistry(tuple(manager.sources.values())).describe(
            plugin_id, state=manager.states.get(plugin_id, "missing"))
        declared = tuple(metadata["event_subscriptions"])
        allowed = approved.get(plugin_id, frozenset())
        desired = tuple(request.form.getlist("event_type"))
        if (len(set(desired)) != len(desired)
                or not set(desired).issubset(set(declared) & allowed)):
            abort(400)
        if desired and manager.states.get(plugin_id) != "enabled":
            abort(409)
        try:
            event_store.reconcile_subscriptions(
                plugin_id, desired_event_types=desired,
                approved_event_types=allowed,
                actor_ref=_safe_actor_id(identity))
        except CoreEventError:
            abort(400)
        except Exception:
            abort(503)
        return _no_store(redirect(url_for(
            "core_event_subscription_admin.event_subscriptions_page"), code=303))

    app.register_blueprint(blueprint, url_prefix="/dashboard/admin")
    app.extensions["47flare.event_subscription_admin.enabled"] = True
    return True
