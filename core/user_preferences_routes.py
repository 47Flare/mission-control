"""Authenticated HTTP API for global Core user preferences."""
from __future__ import annotations

from flask import abort, jsonify, request

from .user_preferences import UserPreferencesError


def register_user_preferences_routes(app, *, provider, identity_service, csrf):
    if provider is None or identity_service is None or csrf is None:
        raise ValueError("user preferences route requires Core providers")

    def current_identity():
        identity = identity_service.current_identity()
        if (identity is None or getattr(identity, "authenticated", False) is not True
                or getattr(identity, "role", None) not in {"client", "superadmin"}):
            abort(401)
        return identity

    def response():
        snapshot = provider.current()
        result = jsonify({
            "language": snapshot.language,
            "language_preference": snapshot.language_preference,
            "theme": snapshot.theme,
            "csrf_token": csrf.token(),
        })
        result.headers["Cache-Control"] = "no-store"
        result.headers["Vary"] = "Cookie, Accept-Language"
        return result

    @app.get("/api/v1/core/preferences")
    def core_user_preferences_get():
        current_identity()
        try:
            return response()
        except UserPreferencesError as exc:
            if str(exc) == "identity_not_authenticated":
                abort(401)
            abort(503)
        except Exception:
            abort(503)

    @app.put("/api/v1/core/preferences")
    def core_user_preferences_put():
        current_identity()
        if not csrf.validate_current_request():
            abort(400)
        if not request.is_json:
            abort(400)
        payload = request.get_json(silent=True)
        if (not isinstance(payload, dict) or not payload
                or set(payload) - {"language", "theme"}
                or any(type(value) is not str for value in payload.values())):
            abort(400)
        try:
            provider.update_current(language=payload.get("language"),
                                    theme=payload.get("theme"))
            return response()
        except UserPreferencesError as exc:
            code = str(exc)
            if code == "identity_not_authenticated":
                abort(401)
            if code in {"language_invalid", "theme_invalid", "preferences_update_empty"}:
                abort(400)
            abort(503)
        except Exception:
            abort(503)
