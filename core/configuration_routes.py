"""Opt-in Superadmin UI for Core and plugin settings.

The routes require a host-provisioned CoreSettingsAccess adapter. Secret values
are accepted only by dedicated CSRF-protected global settings actions and are
never rendered back to the browser.
"""
from __future__ import annotations

from flask import (abort, current_app, redirect, render_template, request,
                   url_for)

from .configuration import ConfigurationConflict, ConfigurationError
from .contracts import AuthorizationDecision, AuthorizationRequest


def register_core_settings_routes(app, access=None):
    """Register settings routes before serving, when host explicitly opts in.

    A host may call this after the ordinary Core composition but before it
    exposes the Flask app. No database schema is initialized here.
    """
    if access is not None:
        existing = app.extensions.get("47flare.core_settings_access")
        if existing is not None and existing is not access:
            raise ValueError("a different Core settings adapter is already installed")
        app.extensions["47flare.core_settings_access"] = access
    access = app.extensions.get("47flare.core_settings_access")
    if access is None:
        return False
    if (app.config.get("FLAREBO_LAB") != "1"
            and "47flare.standalone.root" not in app.extensions):
        raise ValueError("Core settings routes require lab or standalone host")
    if "core_settings" in app.view_functions:
        raise ValueError("Core settings routes already registered")
    csrf = app.extensions.get("47flare.csrf")
    if csrf is None or not callable(getattr(csrf, "validate_current_request", None)):
        raise ValueError("Core settings routes require host CSRF protection")

    def require_identity():
        manager = current_app.extensions.get("47flare.plugin_manager")
        if manager is None:
            abort(503)
        try:
            identity = manager.services.identity.current_identity()
        except Exception:
            abort(403)
        if identity is None or identity.authenticated is not True:
            abort(401)
        return manager, identity

    def require_admin():
        manager, identity = require_identity()
        if identity.role != "superadmin":
            abort(403)
        try:
            decision = manager.services.authorization.authorize(
                AuthorizationRequest(identity=identity, permission="admin:core"))
        except Exception:
            abort(403)
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            abort(403)
        return identity

    def no_store(response):
        response = current_app.make_response(response)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def sections(language, scopes):
        result = []
        for plugin_id, schema in sorted(access.schemas.items()):
            for scope in scopes:
                fields = [field for field in schema.fields if scope in field.scopes]
                if not fields:
                    continue
                try:
                    snapshot = access.read(plugin_id, scope=scope)
                except PermissionError:
                    # Account/user settings are listed only when Core grants
                    # configure access for the current identity and context.
                    continue
                except Exception:
                    current_app.logger.error("Core settings read failed")
                    abort(503)
                rendered = []
                for field in fields:
                    label = field.label or {}
                    current = snapshot["values"].get(field.key)
                    rendered.append({
                        "key": field.key,
                        "type": field.field_type,
                        "label": label.get(language, field.key),
                        "default": field.default,
                        "value": current,
                        "options": field.options,
                        "required": field.required,
                    })
                result.append({"plugin_id": plugin_id, "scope": scope,
                               "revision": snapshot["revision"],
                               "fields": rendered})
        return result

    def submitted_values(schema, scope):
        fields = [field for field in schema.fields if scope in field.scopes]
        allowed_inputs = {"setting." + field.key for field in fields
                          if field.field_type != "secret"}
        submitted_inputs = {key for key in request.form if key.startswith("setting.")}
        if submitted_inputs - allowed_inputs:
            raise ConfigurationError("settings form contains undeclared fields")
        values = {}
        for field in fields:
            if field.field_type == "secret":
                continue
            raw = request.form.get("setting." + field.key)
            if field.field_type == "boolean":
                if raw == "" and not field.required:
                    continue
                if raw not in {"true", "false"}:
                    raise ConfigurationError("invalid boolean setting")
                value = raw == "true"
            elif field.field_type in {"number", "port"}:
                if raw is None:
                    continue
                value = (float(raw) if field.field_type == "number" and "." in raw
                         else int(raw))
            else:
                if raw is None:
                    continue
                value = raw
            values[field.key] = field.validate(value)
        raw_revision = request.form.get("revision", "")
        if not raw_revision.isdecimal():
            raise ConfigurationError("invalid settings revision")
        return values, int(raw_revision)

    @app.get("/dashboard/admin/settings", endpoint="core_settings")
    def core_settings():
        require_admin()
        language = request.args.get("lang")
        if language not in {"pt", "en"}:
            language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        try:
            data = sections(language, ("core", "plugin"))
        except Exception:
            current_app.logger.error("Core settings page unavailable")
            return "Core settings are unavailable.", 503
        return no_store(render_template("core_settings.html", sections=data,
            language=language, csrf=csrf.token(), error=request.args.get("error"),
            success=request.args.get("success"),
            title_pt="Configurações do Core", title_en="Core settings",
            back_href="/dashboard/admin/core", form_prefix="/dashboard/admin/settings"))

    @app.get("/dashboard/settings", endpoint="core_scoped_settings")
    def core_scoped_settings():
        require_identity()
        language = request.args.get("lang")
        if language not in {"pt", "en"}:
            language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        try:
            data = sections(language, ("account", "user"))
        except Exception:
            current_app.logger.error("Scoped Core settings page unavailable")
            return "Settings are unavailable.", 503
        return no_store(render_template("core_settings.html", sections=data,
            language=language, csrf=csrf.token(), error=request.args.get("error"),
            success=request.args.get("success"),
            title_pt="Definições da conta e do utilizador",
            title_en="Account and user settings", back_href="/dashboard/",
            form_prefix="/dashboard/settings"))

    @app.post("/dashboard/admin/settings/<plugin_id>/<scope>/secret/<setting_key>",
              endpoint="core_settings_secret_update")
    def core_settings_secret_update(plugin_id, scope, setting_key):
        if csrf.validate_current_request() is not True:
            abort(400)
        require_admin()
        schema = access.schemas.get(plugin_id)
        if schema is None or scope not in {"core", "plugin"}:
            abort(404)
        raw_revision = request.form.get("revision", "")
        secret_value = request.form.get("secret_value")
        if not raw_revision.isdecimal() or not isinstance(secret_value, str):
            return no_store(redirect(url_for("core_settings", error="update_refused"), code=303))
        try:
            access.write_secret(plugin_id, setting_key, secret_value, scope=scope,
                                expected_revision=int(raw_revision))
        except ConfigurationConflict:
            return no_store(redirect(url_for("core_settings", error="revision_changed"), code=303))
        except (ValueError, PermissionError, TypeError):
            return no_store(redirect(url_for("core_settings", error="update_refused"), code=303))
        except Exception:
            current_app.logger.error("Core secret setting update failed")
            return "Core settings are unavailable.", 503
        return no_store(redirect(url_for("core_settings", success="updated"), code=303))

    @app.post("/dashboard/admin/settings/<plugin_id>/<scope>/secret/<setting_key>/revoke",
              endpoint="core_settings_secret_revoke")
    def core_settings_secret_revoke(plugin_id, scope, setting_key):
        if csrf.validate_current_request() is not True:
            abort(400)
        require_admin()
        if plugin_id not in access.schemas or scope not in {"core", "plugin"}:
            abort(404)
        raw_revision = request.form.get("revision", "")
        if not raw_revision.isdecimal():
            return no_store(redirect(url_for("core_settings", error="update_refused"), code=303))
        try:
            access.revoke_secret(plugin_id, setting_key, scope=scope,
                                 expected_revision=int(raw_revision))
        except ConfigurationConflict:
            return no_store(redirect(url_for("core_settings", error="revision_changed"), code=303))
        except (ValueError, PermissionError, TypeError):
            return no_store(redirect(url_for("core_settings", error="update_refused"), code=303))
        except Exception:
            current_app.logger.error("Core secret setting revocation failed")
            return "Core settings are unavailable.", 503
        return no_store(redirect(url_for("core_settings", success="updated"), code=303))

    @app.post("/dashboard/admin/settings/<plugin_id>/<scope>", endpoint="core_settings_update")
    def core_settings_update(plugin_id, scope):
        if csrf.validate_current_request() is not True:
            abort(400)
        require_admin()
        schema = access.schemas.get(plugin_id)
        if schema is None or scope not in {"core", "plugin"}:
            abort(404)
        try:
            values, revision = submitted_values(schema, scope)
            access.write(plugin_id, scope=scope, values=values,
                         expected_revision=revision)
        except ConfigurationConflict:
            return no_store(redirect(url_for("core_settings", error="revision_changed"), code=303))
        except (ValueError, PermissionError, TypeError):
            return no_store(redirect(url_for("core_settings", error="update_refused"), code=303))
        except Exception:
            current_app.logger.error("Core settings update failed")
            return "Core settings are unavailable.", 503
        return no_store(redirect(url_for("core_settings", success="updated"), code=303))

    @app.post("/dashboard/settings/<plugin_id>/<scope>", endpoint="core_scoped_settings_update")
    def core_scoped_settings_update(plugin_id, scope):
        if csrf.validate_current_request() is not True:
            abort(400)
        require_identity()
        schema = access.schemas.get(plugin_id)
        if schema is None or scope not in {"account", "user"}:
            abort(404)
        try:
            values, revision = submitted_values(schema, scope)
            access.write(plugin_id, scope=scope, values=values,
                         expected_revision=revision)
        except ConfigurationConflict:
            return no_store(redirect(url_for("core_scoped_settings",
                error="revision_changed"), code=303))
        except (ValueError, PermissionError, TypeError):
            return no_store(redirect(url_for("core_scoped_settings",
                error="update_refused"), code=303))
        except Exception:
            current_app.logger.error("Scoped Core settings update failed")
            return "Settings are unavailable.", 503
        return no_store(redirect(url_for("core_scoped_settings",
            success="updated"), code=303))

    app.jinja_env.globals["core_settings_enabled"] = True
    app.extensions["47flare.core_settings_routes.enabled"] = True
    return True
