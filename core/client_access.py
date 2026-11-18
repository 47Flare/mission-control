"""Standalone client activation, login, account context and scoped resources."""
from __future__ import annotations

import secrets
from pathlib import Path

from flask import (Blueprint, abort, current_app, redirect, render_template,
                   request, send_from_directory, session)

from .contracts import AuthorizationDecision, AuthorizationRequest, Identity


class StandaloneClientAccess:
    def __init__(self, store, auth_store, rate_limit_key):
        self.store, self.auth_store, self.rate_limit_key = store, auth_store, rate_limit_key

    def establish_google_identity(self, user_id):
        """Start a client session only for an active Core user with an existing linked sub."""
        db = self.store._connect()
        try:
            row = db.execute("SELECT c.session_version FROM core_users u "
                "JOIN core_client_credentials c ON c.user_id=u.id "
                "WHERE u.id=? AND u.role='client' AND u.status='active'", (user_id,)).fetchone()
        finally:
            db.close()
        if row is None:
            return False
        old_binding = session.get("standalone_gateway_binding")
        host = current_app.extensions.get("47flare.application_gateway.host")
        if host is not None:
            host.revoke_binding(old_binding)
        session.clear()
        session.permanent = True
        session["standalone_client_id"] = user_id
        session["standalone_client_version"] = int(row["session_version"])
        session["standalone_gateway_binding"] = secrets.token_urlsafe(32)
        host = current_app.extensions.get("47flare.application_gateway.host")
        if host is not None:
            host.activate_binding(session_binding=session["standalone_gateway_binding"],
                                  subject_id=user_id, role="client",
                                  session_version=int(row["session_version"]))
        return True

    def current_identity(self):
        admin_id = session.get("standalone_admin_id")
        version = session.get("standalone_session_version")
        if isinstance(admin_id, str) and type(version) is int:
            row = self.auth_store.get_active_admin(admin_id)
            if row and row["session_version"] == version:
                return Identity(str(row["admin_id"]), None, "superadmin", True)
            return None
        user_id = session.get("standalone_client_id")
        version = session.get("standalone_client_version")
        account_id = session.get("standalone_client_account_id")
        if not isinstance(user_id, str) or type(version) is not int:
            return None
        try:
            live_id = self.store.client_identity(user_id, version, account_id)
        except Exception:
            current_app.logger.error("standalone client identity store unavailable")
            return None
        if live_id is None:
            return None
        if account_id is not None and not self.store.select_client_account(user_id, account_id):
            session.pop("standalone_client_account_id", None)
            return Identity(live_id, None, "client", True)
        return Identity(live_id, account_id, "client", True)

    def contexts(self):
        identity = self.current_identity()
        return self.store.client_contexts(identity.subject_id) if identity and identity.role == "client" else []

    def current_context(self):
        identity = self.current_identity()
        if not identity or identity.role != "client" or not identity.account_id:
            return None
        item = self.store.select_client_account(identity.subject_id, identity.account_id)
        return ({"account_id": item["account_id"], "name": item["name"],
                 "client": {"id": item["account_id"]},
                 "access_client_id": item["account_id"]} if item else None)

    def select(self, account_id):
        identity = self.current_identity()
        if not identity or identity.role != "client":
            abort(403)
        item = self.store.select_client_account(identity.subject_id, account_id)
        if not item:
            abort(403)
        host = current_app.extensions.get("47flare.application_gateway.host")
        binding = session.get("standalone_gateway_binding")
        if host is not None and isinstance(binding, str):
            host.change_binding_account(binding, item["account_id"])
        session["standalone_client_account_id"] = item["account_id"]
        return dict(item)

    def password_change_required(self):
        identity = self.current_identity()
        return bool(identity and identity.role == "client"
                    and self.store.client_password_change_required(identity.subject_id))

    def authorize(self, request_: AuthorizationRequest):
        identity = self.current_identity()
        supplied = request_.identity
        if identity is None or not isinstance(supplied, Identity) or identity != supplied:
            return AuthorizationDecision(False, "identity_not_current")
        if identity.role == "superadmin":
            return AuthorizationDecision(bool(request_.permission.startswith("admin:")), "admin_only")
        if identity.role != "client" or not identity.account_id:
            return AuthorizationDecision(False, "permission_denied")
        if request_.permission == "core:authenticated":
            allowed = bool(self.store.select_client_account(identity.subject_id,
                                                            identity.account_id))
            return AuthorizationDecision(allowed, "authenticated" if allowed else "permission_denied")
        manager = current_app.extensions.get("47flare.plugin_manager")
        if (request_.permission != "servers:view"
                and (manager is None or request_.permission not in manager.permissions)):
            return AuthorizationDecision(False, "plugin_permission_unavailable")
        allowed = self.store.has_permission(identity.subject_id, identity.account_id,
                                            request_.permission, request_.resource_id)
        return AuthorizationDecision(allowed, "granted" if allowed else "permission_denied")

    def issue_activation(self, user_id, actor):
        return self.store.issue_activation(user_id, actor)

    def blueprint(self, csrf):
        bp = Blueprint("standalone_client_access", __name__)

        @bp.before_app_request
        def require_temporary_password_rotation():
            if (self.password_change_required()
                    and request.path not in {"/dashboard/client/password", "/dashboard/client/login",
                                             "/dashboard/logout", "/dashboard/client-activation.js"}):
                return redirect("/dashboard/client/password", code=303)

        @bp.get("/dashboard/activate")
        def activate_page():
            token = request.args.get("token", "")
            if len(token) > 256:
                abort(400)
            response = current_app.make_response(render_template(
                "standalone_client_activate.html", token=token,
                csrf=csrf.token(), error=None))
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response

        @bp.get("/dashboard/client-activation.js")
        def activation_script():
            asset_root = Path(__file__).resolve().parents[1] / "static"
            return send_from_directory(asset_root, "client-activation.js",
                                       mimetype="application/javascript")

        @bp.post("/dashboard/activate")
        def activate_submit():
            if csrf.validate_current_request() is not True:
                abort(400)
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirm", "")
            token = request.form.get("token", "")
            if password != confirmation or len(password) < 14:
                return render_template("standalone_client_activate.html", token=token,
                                       csrf=csrf.token(), error="password_invalid"), 400
            if not self.store.activate_client(token, password):
                return render_template("standalone_client_activate.html", token="",
                                       csrf=csrf.token(), error="activation_invalid"), 400
            return redirect("/dashboard/client/login?activated=1", code=303)

        @bp.get("/dashboard/client/login")
        def client_login_page():
            identity = self.current_identity()
            if identity and identity.role == "client":
                if self.password_change_required():
                    return redirect("/dashboard/client/password", code=303)
                return redirect("/dashboard/select-account", code=303)
            response = current_app.make_response(render_template(
                "standalone_client_login.html", csrf=csrf.token(), error=None,
                activated=request.args.get("activated") == "1",
                google_enabled=current_app.extensions.get(
                    "47flare.google_oidc.enabled") is True))
            response.headers["Cache-Control"] = "no-store"
            return response

        @bp.post("/dashboard/client/login")
        def client_login_submit():
            if csrf.validate_current_request() is not True:
                abort(400)
            email, password = request.form.get("email", ""), request.form.get("password", "")
            try:
                authenticated = self.store.authenticate_client(
                    email, password, auth_store=self.auth_store,
                    remote_addr=request.remote_addr)
            except Exception:
                current_app.logger.error("standalone client authentication unavailable")
                return "O serviço de autenticação está indisponível.", 503
            if authenticated is None:
                self.auth_store.emit("auth.client_login", {
                    "actor_hash": "anonymous", "result": "denied"})
                return render_template("standalone_client_login.html", csrf=csrf.token(),
                                       error="invalid_credentials", activated=False), 401
            old_binding = session.get("standalone_gateway_binding")
            host = current_app.extensions.get("47flare.application_gateway.host")
            if host is not None:
                host.revoke_binding(old_binding)
            session.clear()
            session.permanent = True
            session["standalone_client_id"], session["standalone_client_version"] = authenticated
            session["standalone_gateway_binding"] = secrets.token_urlsafe(32)
            host = current_app.extensions.get("47flare.application_gateway.host")
            if host is not None:
                host.activate_binding(session_binding=session["standalone_gateway_binding"],
                                      subject_id=authenticated[0], role="client",
                                      session_version=authenticated[1])
            self.auth_store.emit("auth.client_login", {
                "actor_hash": authenticated[0], "result": "authenticated"})
            if self.password_change_required():
                return redirect("/dashboard/client/password", code=303)
            contexts = self.store.client_contexts(authenticated[0])
            if not contexts:
                if host is not None:
                    host.revoke_binding(session.get("standalone_gateway_binding"))
                session.clear()
                abort(403)
            if len(contexts) == 1:
                self.select(contexts[0]["account_id"])
                return redirect("/dashboard/client/", code=303)
            return redirect("/dashboard/select-account", code=303)

        @bp.get("/dashboard/select-account")
        def account_select_page():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                abort(401)
            if self.password_change_required():
                return redirect("/dashboard/client/password", code=303)
            contexts = self.contexts()
            if not contexts:
                abort(403)
            return render_template("client_select_account.html", contexts=[{
                "context_client_id": item["account_id"],
                "access_client_id": item["account_id"],
                "name": item["name"], "delegated": False,
                "access_name": item["name"]} for item in contexts],
                selected=self.current_context(), csrf=csrf.token())

        @bp.post("/dashboard/select-account")
        def account_select_submit():
            if csrf.validate_current_request() is not True:
                abort(400)
            if self.password_change_required():
                return redirect("/dashboard/client/password", code=303)
            self.select(request.form.get("context_client_id", ""))
            return redirect("/dashboard/client/", code=303)

        @bp.get("/dashboard/client/password")
        def client_password_page():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                return redirect("/dashboard/client/login", code=303)
            if not self.password_change_required():
                return redirect("/dashboard/select-account", code=303)
            response = current_app.make_response(render_template(
                "standalone_client_password_change.html", csrf=csrf.token(), error=None))
            response.headers["Cache-Control"] = "no-store"
            return response

        @bp.post("/dashboard/client/password")
        def client_password_submit():
            if csrf.validate_current_request() is not True:
                abort(400)
            identity = self.current_identity()
            if identity is None or identity.role != "client" or not self.password_change_required():
                abort(403)
            current_password = request.form.get("current_password", "")
            password = request.form.get("password", "")
            confirmation = request.form.get("password_confirm", "")
            if password != confirmation:
                return render_template("standalone_client_password_change.html",
                                       csrf=csrf.token(), error="password_mismatch"), 400
            try:
                self.store.change_client_password(identity.subject_id, current_password, password)
            except ValueError as exc:
                code = str(exc) if str(exc) in {"password_invalid", "password_change_unavailable"} else "password_change_unavailable"
                return render_template("standalone_client_password_change.html",
                                       csrf=csrf.token(), error=code), 400
            except Exception:
                current_app.logger.error("standalone client password rotation failed")
                return "A alteração da password não está disponível.", 503
            session.clear()
            return redirect("/dashboard/client/login?password_changed=1", code=303)

        @bp.get("/dashboard/client/resources")
        def client_resources():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                return redirect("/dashboard/client/login", code=303)
            decision = self.authorize(AuthorizationRequest(identity, "servers:view"))
            if not decision.allowed:
                abort(403)
            rows = self.store.client_servers(identity.subject_id, identity.account_id)
            return render_template("standalone_client_resources.html", rows=rows)

        @bp.get("/dashboard/client/resources/<resource_id>")
        def client_resource(resource_id):
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                abort(401)
            decision = self.authorize(AuthorizationRequest(
                identity, "servers:view", resource_id=resource_id))
            if not decision.allowed:
                abort(403)
            row = self.store.client_servers(identity.subject_id, identity.account_id,
                                            resource_id)
            if row is None:
                abort(404)
            return render_template("standalone_client_resources.html", rows=[row])

        return bp

