"""Standalone client activation, login, account context and scoped resources."""
from __future__ import annotations

from pathlib import Path

from flask import (Blueprint, abort, current_app, redirect, render_template,
                   request, send_from_directory, session)

from .contracts import (AuthorizationDecision, AuthorizationRequest, ClientContext,
                        Identity)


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
        session.clear()
        session.permanent = True
        session["standalone_client_id"] = user_id
        session["standalone_client_version"] = int(row["session_version"])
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
                 "access_client_id": item["account_id"],
                 "role": item["role"]} if item else None)

    def core_client_context(self):
        """Return the live, host-resolved account context for Core route guards."""
        identity = self.current_identity()
        if not identity or identity.role != "client" or not identity.account_id:
            return None
        if not self.store.select_client_account(identity.subject_id, identity.account_id):
            return None
        return ClientContext(identity.account_id, identity.account_id, delegated=False)

    def select(self, account_id):
        identity = self.current_identity()
        if not identity or identity.role != "client":
            abort(403)
        item = self.store.select_client_account(identity.subject_id, account_id)
        if not item:
            abort(403)
        session["standalone_client_account_id"] = item["account_id"]
        return dict(item)

    def authorize(self, request_: AuthorizationRequest):
        identity = self.current_identity()
        supplied = request_.identity
        if identity is None or not isinstance(supplied, Identity) or identity != supplied:
            return AuthorizationDecision(False, "identity_not_current")
        if identity.role == "superadmin":
            return AuthorizationDecision(bool(request_.permission.startswith("admin:")), "admin_only")
        if identity.role != "client" or not identity.account_id:
            return AuthorizationDecision(False, "permission_denied")
        if not identity.authenticated:
            return AuthorizationDecision(False, "identity_not_authenticated")
        client_context = self.core_client_context()
        if client_context is None or client_context.access_account_id != identity.account_id:
            return AuthorizationDecision(False, "client_context_unavailable")
        if request_.client is not None and request_.client != client_context:
            return AuthorizationDecision(False, "client_context_mismatch")
        if request_.permission == "core:authenticated":
            allowed = True
            return AuthorizationDecision(allowed, "authenticated" if allowed else "permission_denied")
        if request_.resource_id is not None:
            try:
                resolved = self.store.resolve_resource_context(
                    request_.resource_id,
                    request_.resource_context.resource_type
                    if request_.resource_context is not None else None)
            except Exception:
                return AuthorizationDecision(False, "resource_context_unavailable")
            if (resolved is None
                    or (request_.resource_context is not None
                        and request_.resource_context != resolved)
                    or resolved.resource_id != request_.resource_id
                    or resolved.owner_account_id != client_context.owner_account_id
                    or not resolved.active):
                return AuthorizationDecision(False, "resource_context_mismatch")
        manager = current_app.extensions.get("47flare.plugin_manager")
        if (request_.permission != "servers:view"
                and (manager is None or request_.permission not in manager.permissions)):
            return AuthorizationDecision(False, "plugin_permission_unavailable")
        allowed = self.store.has_permission(identity.subject_id, identity.account_id,
                                            request_.permission, request_.resource_id,
                                            resource_type=(request_.resource_context.resource_type
                                                if request_.resource_context is not None else None))
        return AuthorizationDecision(allowed, "granted" if allowed else "permission_denied")

    def issue_activation(self, user_id, actor):
        return self.store.issue_activation(user_id, actor)

    def blueprint(self, csrf):
        bp = Blueprint("standalone_client_access", __name__)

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
            session.clear()
            session.permanent = True
            session["standalone_client_id"], session["standalone_client_version"] = authenticated
            self.auth_store.emit("auth.client_login", {
                "actor_hash": authenticated[0], "result": "authenticated"})
            contexts = self.store.client_contexts(authenticated[0])
            if not contexts:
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
            self.select(request.form.get("context_client_id", ""))
            return redirect("/dashboard/client/", code=303)

        @bp.get("/dashboard/client/resources")
        def client_resources():
            identity = self.current_identity()
            if identity is None or identity.role != "client":
                return redirect("/dashboard/client/login", code=303)
            rows = self.store.client_servers(identity.subject_id, identity.account_id)
            if not self.store.has_permission(identity.subject_id, identity.account_id,
                                             "servers:view"):
                rows = [row for row in rows if self.store.has_permission(
                    identity.subject_id, identity.account_id, "servers:view", row["id"])]
                if not rows:
                    abort(403)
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

        @bp.get("/dashboard/client/permissions")
        def client_account_permissions():
            identity = self.current_identity()
            if identity is None or identity.role != "client" or not identity.account_id:
                return redirect("/dashboard/client/login", code=303)
            try:
                snapshot = self.store.delegation_snapshot(
                    identity.subject_id, identity.account_id)
            except Exception:
                current_app.logger.error("client permission delegation read failed")
                return "A gestão de acessos está indisponível.", 503
            if snapshot is None:
                abort(403)
            return render_template("client_permissions.html", data=snapshot,
                manager_id=identity.subject_id,
                csrf=csrf.token(), success=request.args.get("success") == "1",
                error=request.args.get("error"),
                language=request.accept_languages.best_match(["pt", "en"]) or "pt")

        @bp.post("/dashboard/client/permissions")
        def client_account_permissions_mutate():
            if csrf.validate_current_request() is not True:
                abort(400)
            identity = self.current_identity()
            if identity is None or identity.role != "client" or not identity.account_id:
                abort(403)
            action = request.form.get("action", "")
            target = request.form.get("user_id", "")
            capability = request.form.get("capability", "")
            try:
                if action == "delegate":
                    self.store.delegate_permission(identity.subject_id, target,
                                                   identity.account_id, capability)
                elif action == "revoke":
                    self.store.revoke_delegated_permission(identity.subject_id, target,
                                                            identity.account_id, capability)
                else:
                    abort(400)
            except ValueError as exc:
                current_app.logger.info("client permission delegation rejected (%s)",
                                        str(exc))
                return redirect("/dashboard/client/permissions?error=operation", code=303)
            except Exception:
                current_app.logger.error("client permission delegation write failed")
                return "A alteração de acessos está indisponível.", 503
            return redirect("/dashboard/client/permissions?success=1", code=303)

        return bp

