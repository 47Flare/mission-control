"""Superadmin-only Dashboard for Core accounts, users and inventory."""
from flask import abort, current_app, redirect, render_template, request

from .contracts import AuthorizationDecision, AuthorizationRequest


def register_administration_routes(app, store, client_access):
    if "47flare.standalone.root" not in app.extensions:
        raise ValueError("Core administration requires standalone host")

    def require_admin():
        manager = current_app.extensions.get("47flare.plugin_manager")
        if manager is None:
            abort(503)
        identity = manager.services.identity.current_identity()
        if identity is None or identity.authenticated is not True:
            abort(401)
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

    @app.get("/dashboard/admin/core", defaults={"section": "overview"})
    @app.get("/dashboard/admin/core/<section>")
    def core_administration_page(section):
        identity = require_admin()
        if section not in {"overview", "accounts", "users", "servers", "permissions", "audit"}:
            abort(404)
        try:
            snapshot = store.snapshot()
        except Exception:
            current_app.logger.error("Core administration read failed")
            return "Core administration is unavailable.", 503
        csrf = current_app.extensions["47flare.csrf"].token()
        requested_language = request.args.get("lang")
        language = requested_language if requested_language in {"pt", "en"} else (
            request.accept_languages.best_match(["pt", "en"]) or "pt")
        return no_store(render_template("core_administration.html", data=snapshot,
                                        csrf=csrf, error=request.args.get("error"),
                                        language=language, section=section))

    @app.post("/dashboard/admin/core")
    def core_administration_mutate():
        identity = require_admin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        action = request.form.get("action", "")
        if action == "auth_unlock":
            target_id = request.form.get("user_id", "")
            auth_store = current_app.extensions.get("47flare.local_auth_store")
            if (not isinstance(target_id, str) or len(target_id) > 64
                    or auth_store is None):
                abort(400)
            if not auth_store.unlock_identity(target_id, identity.subject_id):
                return no_store(redirect("/dashboard/admin/core/users?error=unlock_unavailable", code=303))
            return no_store(redirect("/dashboard/admin/core/users?unlocked=1", code=303))
        if len(action) > 40:
            abort(400)
        if action == "user_activation_issue":
            user_id = request.form.get("user_id", "")
            try:
                token = client_access.issue_activation(user_id, identity.subject_id)
            except ValueError as exc:
                return no_store(redirect("/dashboard/admin/core?error=" + str(exc), code=303))
            link = request.url_root.rstrip("/") + "/dashboard/activate#" + token
            response = render_template("core_activation_issued.html", link=link)
            return no_store(response)
        try:
            store.mutate(identity.subject_id, action, request.form)
        except ValueError as exc:
            code = str(exc)
            return no_store(redirect("/dashboard/admin/core?error=" + code, code=303))
        except Exception:
            current_app.logger.error("Core administration change failed")
            return "Core administration change failed.", 503
        return no_store(redirect("/dashboard/admin/core", code=303))
