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

    @app.get("/dashboard/admin/core/superadmins")
    def core_superadmins_page():
        require_admin()
        try:
            snapshot = store.snapshot()
        except Exception:
            current_app.logger.error("Core superadmin read failed")
            return "Core administration is unavailable.", 503
        language = request.accept_languages.best_match(["pt", "en"]) or "pt"
        return no_store(render_template("core_superadmins.html", data=snapshot, language=language,
            csrf=current_app.extensions["47flare.csrf"].token(), error=request.args.get("error"),
            google_enabled=current_app.extensions.get("47flare.google_oidc.enabled") is True,
            google_linked=request.args.get("google") == "linked"))

    @app.get("/dashboard/admin/activate")
    def superadmin_activate_page():
        return no_store(render_template("core_superadmin_activate.html",
            csrf=current_app.extensions["47flare.csrf"].token(),
            language=request.accept_languages.best_match(["pt", "en"]) or "pt"))

    @app.post("/dashboard/admin/activate")
    def superadmin_activate_submit():
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        if request.form.get("password") != request.form.get("password_confirm"):
            return no_store((render_template("core_superadmin_activate.html", csrf=csrf.token(),
                language=request.accept_languages.best_match(["pt", "en"]) or "pt",
                error="password_mismatch"), 400))
        try:
            ok = store.activate_superadmin_invite(request.form.get("token", ""),
                                                   request.form.get("password", ""))
        except Exception:
            current_app.logger.error("Superadmin activation failed")
            return "A ativação não está disponível.", 503
        if not ok:
            return no_store((render_template("core_superadmin_activate.html", csrf=csrf.token(),
                language=request.accept_languages.best_match(["pt", "en"]) or "pt",
                error="invite_invalid"), 400))
        return no_store(redirect("/dashboard/login?activated=1", code=303))

    @app.post("/dashboard/admin/core")
    def core_administration_mutate():
        identity = require_admin()
        csrf = current_app.extensions.get("47flare.csrf")
        if csrf is None or csrf.validate_current_request() is not True:
            abort(400)
        action = request.form.get("action", "")
        if action in {"superadmin_email_change", "superadmin_promote", "superadmin_invite",
                      "superadmin_revoke", "superadmin_invite_revoke"}:
            auth_store = current_app.extensions.get("47flare.local_auth_store")
            password = request.form.get("current_password", "")
            if auth_store is None or not auth_store.verify_reauthentication(
                    identity.subject_id, password):
                return no_store(redirect("/dashboard/admin/core/superadmins?error=reauth_failed", code=303))
            try:
                if action == "superadmin_email_change":
                    email = store.set_superadmin_email(identity.subject_id,
                                                       request.form.get("email", ""))
                    auth_store.emit("auth.superadmin_email_changed", {
                        "actor_hash": identity.subject_id, "result": "changed"})
                    current_app.extensions["47flare.plugin_manager"].services.sessions.invalidate()
                    return no_store(redirect("/dashboard/login", code=303))
                if action == "superadmin_promote":
                    target = request.form.get("user_id", "")
                    if target == identity.subject_id:
                        raise ValueError("self_promotion_forbidden")
                    store.promote_superadmin(identity.subject_id, target)
                elif action == "superadmin_invite":
                    user_id, token = store.issue_superadmin_invite(identity.subject_id,
                        request.form.get("email", ""), request.form.get("display_name", ""))
                    link = request.url_root.rstrip("/") + "/dashboard/admin/activate#" + token
                    return no_store(render_template("core_superadmin_invite_issued.html", link=link,
                        language=request.accept_languages.best_match(["pt", "en"]) or "pt"))
                elif action == "superadmin_revoke":
                    store.revoke_superadmin(identity.subject_id, request.form.get("user_id", ""))
                else:
                    store.revoke_superadmin_invite(identity.subject_id,
                                                   request.form.get("user_id", ""))
            except ValueError as exc:
                return no_store(redirect("/dashboard/admin/core/superadmins?error=" + str(exc), code=303))
            except Exception:
                current_app.logger.error("Core superadmin change failed")
                return "Core superadmin change failed.", 503
            return no_store(redirect("/dashboard/admin/core/superadmins", code=303))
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
